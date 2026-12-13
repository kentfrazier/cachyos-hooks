"""Replay ambient lookups for the disposable stock mkinitcpio 42.2 profile.

This supplements the image-bound generator report. It assumes the separately
checked stock hook scripts and default search paths. It covers x86_64, an
ext4 root, default US console keymaps and local NSS. It does not model other
filesystems, separate /usr, mdraid, other console settings, custom hooks or
arbitrary loader search paths. Selected source bytes and module firmware lookup
results belong to the generator report.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from validator.artifacts import UnknownArtifacts


_ROOT_UID = 0
_FILE_LIMIT = 16 * 1024 * 1024
_ENTRY_LIMIT = 64 * 1024
_UEVENT = re.compile(rb"(?:DRIVER|MODALIAS)=(.+)")
_LIBRARY = re.compile(r"lib[^/]+\.so(?:\..+)?")
_GROUPS = (
    "root", "adm", "audio", "clock", "disk", "input", "kmem", "kvm", "lp",
    "optical", "render", "sgx", "storage", "systemd-journal", "tty", "utmp",
    "uucp", "video", "wheel",
)
_NSS_GROUP = {"files", "files systemd", "files [SUCCESS=merge] systemd"}
_SYSTEMD = ("usr/lib/systemd/system", "etc/systemd/system", "usr/local/lib/systemd/system")


def _state(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mode, info.st_size


def _lstat(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def _protected(info):
    return info.st_uid == _ROOT_UID and (stat.S_ISLNK(info.st_mode) or not info.st_mode & 0o022)


def _names(path):
    with os.scandir(path) as entries:
        names = []
        for entry in entries:
            if len(names) == _ENTRY_LIMIT:
                raise UnknownArtifacts(f"A stock input directory is oversized: {path}")
            names.append(entry.name)
    return sorted(names)


class _Inventory:
    def __init__(self, root):
        self.root = root
        self.states = {}

    def status(self, name):
        name = Path(name)
        if name not in self.states:
            if name != Path(".") and self.directory(name.parent) is None:
                return None
            path = self.root / name
            info = _lstat(path)
            if info is not None and not _protected(info):
                raise UnknownArtifacts(f"A stock input is not protected: /{name}")
            if len(self.states) == _ENTRY_LIMIT:
                raise UnknownArtifacts("The stock lookup inventory is oversized.")
            self.states[name] = info
        return self.states[name]

    def directory(self, name):
        info = self.status(name)
        if info is not None and not stat.S_ISDIR(info.st_mode):
            raise UnknownArtifacts(f"A stock lookup needs a regular directory: /{name}")
        return None if info is None else self.root / name

    def metadata(self, name):
        info = self.status(name)
        if info is None:
            return None
        mode = info.st_mode
        if stat.S_ISLNK(mode):
            return ["link", os.readlink(self.root / name)]
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
            return mode
        raise UnknownArtifacts(f"A stock lookup found an unsupported path: /{name}")

    def contents(self, name, limit=_FILE_LIMIT):
        info = self.status(name)
        if info is None:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise UnknownArtifacts(f"A stock input needs a regular file: /{name}")
        fd = os.open(self.root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if _state(info) != _state(os.fstat(fd)):
                raise UnknownArtifacts(f"A stock input changed while opening it: /{name}")
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise UnknownArtifacts(f"A stock input file is oversized: /{name}")
        return data

    def file_digest(self, name):
        data = self.contents(name)
        return None if data is None else [self.metadata(name), sha256(data).hexdigest()]

    def candidates(self, name, *, matches=lambda name: True, recursive=False):
        directory = self.directory(name)
        if directory is None:
            return None
        pending = [Path(name)]
        entries = []
        while pending:
            parent = pending.pop()
            for basename in _names(self.root / parent):
                path = parent / basename
                if not recursive and not matches(basename):
                    continue
                info = self.status(path)
                if info is None:
                    raise UnknownArtifacts(f"A stock lookup candidate disappeared: /{path}")
                mode = info.st_mode
                if recursive and stat.S_ISDIR(mode):
                    pending.append(path)
                if matches(basename) or stat.S_ISDIR(mode):
                    entries.append([str(path), self.metadata(path)])
        return [self.metadata(name), sorted(entries)]

    def check_stable(self):
        for name, before in self.states.items():
            after = _lstat(self.root / name)
            if ((before is None) != (after is None)
                    or before is not None and _state(before) != _state(after)):
                raise UnknownArtifacts(f"A stock lookup changed during inspection: /{name}")


def _run(inventory, tool, *args):
    if inventory.root != Path("/"):
        raise UnknownArtifacts("Ambient commands require the running stock guest.")
    program = "usr/bin/" + tool
    info = inventory.status(program)
    if info is None or not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
        raise UnknownArtifacts(f"A stock inspection command is unverified: /{program}")
    return subprocess.run(
        ("/" + program, *args), stdin=subprocess.DEVNULL, capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, timeout=15, check=False,
    )


def _mounts(inventory):
    root = _run(inventory, "findmnt", "-uno", "fstype", "-T", "/")
    usr = _run(inventory, "findmnt", "-unro", "TARGET,FSTYPE", "-T", "/usr")
    fstab = _run(inventory, "findmnt", "-snero", "fstype", "-T", "/usr")
    if (root.returncode or root.stderr or root.stdout != b"ext4\n"
            or usr.returncode or usr.stderr or usr.stdout != b"/ ext4\n"
            or fstab.returncode != 1 or fstab.stdout or fstab.stderr):
        raise UnknownArtifacts("The stock profile requires ext4 and no separate /usr.")
    return ["ext4", None]


def _devices(inventory):
    # Match autodetect's find without following directory symlinks. Keep just
    # the module lookup values, without serials or other uevent fields.
    devices = inventory.directory("sys/devices")
    block = inventory.directory("sys/class/block")
    if devices is None or block is None:
        raise UnknownArtifacts("The stock profile could not observe sysfs devices.")
    pending = [devices]
    values = set()
    count = 0
    while pending:
        parent = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                count += 1
                if count > _ENTRY_LIMIT * 4:
                    raise UnknownArtifacts("The stock hardware inventory is oversized.")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                elif entry.name == "uevent":
                    fd = os.open(entry.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as stream:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            raise UnknownArtifacts("A stock device observation is not a regular file.")
                        data = stream.read(65537)
                    if len(data) > 65536:
                        raise UnknownArtifacts("A stock device observation is oversized.")
                    values.update(match.group(1).decode("ascii")
                                  for line in data.splitlines() if (match := _UEVENT.search(line)))
    if not values:
        raise UnknownArtifacts("The stock profile could not observe autodetect hardware aliases.")
    if any(name.startswith("md") and _lstat(block / name / "md/level") is not None
           for name in _names(block)):
        raise UnknownArtifacts("The stock profile does not cover mdraid.")
    return sorted(values)


def _cpu(inventory):
    if os.uname().machine != "x86_64":
        raise UnknownArtifacts("The stock profile requires x86_64.")
    data = inventory.contents("proc/cpuinfo", 1024 * 1024)
    if data is None:
        raise UnknownArtifacts("The stock CPU signature is unavailable.")
    keys = (b"vendor_id", b"cpu family", b"model", b"stepping")
    signatures = set()
    for processor in data.strip().split(b"\n\n"):
        fields = {}
        for line in processor.splitlines():
            name, _, value = line.partition(b":")
            name = name.strip()
            if name in keys:
                if name in fields:
                    raise UnknownArtifacts("The stock CPU observation repeats a signature field.")
                fields[name] = value.strip()
        if set(fields) != set(keys) or fields[keys[0]] not in {b"GenuineIntel", b"AuthenticAMD"}:
            raise UnknownArtifacts("The stock CPU signature is unavailable or unsupported.")
        numbers = tuple(fields[key] for key in keys[1:])
        if any(re.fullmatch(rb"0|[1-9][0-9]{0,3}", value) is None for value in numbers):
            raise UnknownArtifacts("The stock CPU signature is malformed.")
        signatures.add((fields[keys[0]].decode("ascii"), *(int(value) for value in numbers)))
    if len(signatures) != 1:
        raise UnknownArtifacts("The stock profile requires a uniform CPU signature.")
    return next(iter(signatures))


def _microcode(inventory, cpu):
    vendor, family, model, stepping = cpu
    if vendor == "GenuineIntel":
        name = f"intel-ucode/{family:02x}-{model:02x}-{stepping:02x}"
    elif family >= 21:
        name = f"amd-ucode/microcode_amd_fam{family:x}h.bin"
    else:
        name = "amd-ucode/microcode_amd.bin"
    # The checked Arch /lib alias makes the other two native roots duplicates.
    for directory in ("usr/lib/firmware/updates", "usr/lib/firmware"):
        path = f"{directory}/{name}"
        info = inventory.status(path)
        if info is not None:
            if stat.S_ISDIR(info.st_mode):
                continue
            return ["/" + path, inventory.file_digest(path)]
    return [name, None]


def _groups(inventory):
    policy = inventory.contents("etc/nsswitch.conf", 65536)
    if policy is None:
        raise UnknownArtifacts("The stock local group lookup policy is unavailable.")
    group_policy = []
    for line in policy.decode("ascii").splitlines():
        database, separator, services = line.partition("#")[0].partition(":")
        if separator and database.strip() == "group":
            group_policy.append(" ".join(services.split()))
    if len(group_policy) != 1 or group_policy[0] not in _NSS_GROUP:
        raise UnknownArtifacts("The stock profile supports only local files/systemd NSS groups.")
    info = inventory.status("etc/group")
    if info is None or not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise UnknownArtifacts("The stock local group database is unverified.")
    for socket in ("run/nscd/socket", "var/run/nscd/socket"):
        # Stock /var/run aliases /run. Do not follow any other path for NSS.
        if socket.startswith("var/") and inventory.metadata("var/run") == ["link", "../run"]:
            continue
        if inventory.status(socket) is not None:
            raise UnknownArtifacts("The stock profile does not use an external NSS cache.")
    result = _run(inventory, "getent", "group", *_GROUPS)
    if result.returncode not in {0, 2} or result.stderr or len(result.stdout) > 1024 * 1024:
        raise UnknownArtifacts("Could not verify the stock local group lookup.")
    groups = {}
    for line in result.stdout.splitlines():
        fields = line.split(b":", 3)
        if len(fields) != 4:
            raise UnknownArtifacts("The stock local group lookup returned a malformed entry.")
        name = fields[0].decode("ascii")
        gid = fields[2]
        if name not in _GROUPS or name in groups or re.fullmatch(rb"[0-9]{1,10}", gid) is None:
            raise UnknownArtifacts("The stock local group lookup returned an unsupported entry.")
        groups[name] = gid.decode("ascii")
    if "root" not in groups:
        raise UnknownArtifacts("The stock local group lookup has no root entry.")
    return [group_policy[0], [[name, groups.get(name)] for name in _GROUPS]]


def _console(inventory):
    settings = inventory.contents("etc/vconsole.conf", 65536)
    if settings is not None:
        lines = [line.strip(" \t") for line in settings.decode("ascii").split("\n")]
        assignments = [line for line in lines if line and not line.startswith("#")]
        if len(assignments) > 1 or assignments and re.fullmatch(
            r"""KEYMAP=(?:us|"us"|'us')(?:[ \t]+\#[\t -~]*)?""", assignments[0]
        ) is None:
            raise UnknownArtifacts("The stock profile requires the default US console keymap.")
    return [
        None if settings is None else sha256(settings).hexdigest(),
        inventory.candidates("usr/share/kbd/keymaps", recursive=True),
    ]


def _guard_loader(inventory):
    aliases = {"bin": "usr/bin", "lib": "usr/lib", "lib64": "usr/lib", "usr/lib64": "lib"}
    for name, target in aliases.items():
        if inventory.metadata(name) != ["link", target]:
            raise UnknownArtifacts("The stock profile requires Arch's standard library and binary aliases.")
    if (inventory.status("etc/ld.so.preload") is not None
            or inventory.status("usr/lib/tls") is not None
            or any(name.startswith(("LD_", "NSS_WRAPPER_", "SYSTEMD_NSS_"))
                   for name in os.environ)
            or {"GLIBC_TUNABLES", "SYSTEMD_BYPASS_USERDB"} & os.environ.keys()):
        raise UnknownArtifacts("The stock profile does not cover dynamic loader overrides.")


def _userspace(inventory):
    # Candidate names and metadata detect a new lookup result. The report
    # verifies bytes for sources the generator actually selected.
    units = []
    for base in _SYSTEMD:
        members = inventory.candidates(base, matches=lambda name: not name.startswith("."))
        units.append(members)
        if members is not None:
            for path, _ in members[1]:
                if path.endswith((".wants", ".requires")):
                    units.append(inventory.candidates(path, matches=lambda name: not name.startswith(".")))
    libraries = [
        inventory.candidates(base, matches=lambda name: _LIBRARY.fullmatch(name) is not None)
        for base in ("usr/lib", "usr/lib/systemd")
    ]
    libraries.append(inventory.candidates("usr/lib/glibc-hwcaps", recursive=True))
    return {
        "units": units,
        "udev": [inventory.candidates("usr/lib/udev"), inventory.candidates(
            "usr/lib/udev/rules.d", matches=lambda name: name.endswith(".rules")
        )],
        "nvpcr": inventory.candidates("usr/lib/nvpcr", matches=lambda name: name.endswith(".nvpcr")),
        "optional": {name: inventory.file_digest(name) for name in (
            "etc/fstab.initramfs", "etc/e2fsck.conf", "etc/udev/hwdb.bin",
            "usr/lib/udev/hwdb.bin", "etc/ld.so.cache",
        )},
        "libraries": libraries,
        "helpers": {name: inventory.metadata("usr/bin/" + name) for name in (
            "mount.ext4", "e2fsck", "fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4",
        )},
        "groups": _groups(inventory),
        "console": _console(inventory),
    }


def fingerprint(root=Path("/")):
    """Hash the bounded ambient input observation, or raise UnknownArtifacts."""
    try:
        inventory = _Inventory(Path(root))
        if inventory.directory(".") is None:
            raise UnknownArtifacts("The stock input observation root is unavailable.")
        _guard_loader(inventory)
        hardware = _devices(inventory), _cpu(inventory), _mounts(inventory)
        evidence = [_userspace(inventory), hardware, _microcode(inventory, hardware[1])]
        if hardware != (_devices(inventory), _cpu(inventory), _mounts(inventory)):
            raise UnknownArtifacts("Stock hardware or mount observations changed during inspection.")
        inventory.check_stable()
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as error:
        raise UnknownArtifacts("Could not inspect the stock ambient mkinitcpio inputs.") from error
    data = json.dumps(["mkinitcpio-stock-ambient-v1", evidence], sort_keys=True, separators=(",", ":"))
    return sha256(data.encode("ascii")).hexdigest()
