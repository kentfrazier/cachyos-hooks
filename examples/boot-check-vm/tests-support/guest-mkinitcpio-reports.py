"""Verify input observations from a guarded VM build."""

from collections import deque
from contextlib import contextmanager
from hashlib import file_digest
import os
from pathlib import Path
import re
import stat
import subprocess

from validator.artifacts import UnknownArtifacts


_HEADER = "mkinitcpio-systemd-dropins-v1"
_CONFIG_HEADER = "mkinitcpio-systemd-config-v1"
_HOOKS_HEADER = "mkinitcpio-systemd-config-hooks-v1"
_STOCK_HEADER = "mkinitcpio-stock-inputs-v1"
_REPORT_LIMIT = 256 * 1024
_ROOT_UID = 0
_ROOTS = (Path("etc/systemd/system"), Path("usr/lib/systemd/system"))
_UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@._+-]{0,252}")
_RELEASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
_IMAGE_HASH = re.compile(r"[a-f0-9]{128}")
_HASH = re.compile(r"[a-f0-9]{64}")
_MODE = re.compile(r"(?:0|[1-7][0-7]{0,3})")
_FILE = re.compile(
    r"/(?:etc|usr/lib)/systemd/system/([^/]+)\.d/[A-Za-z0-9][A-Za-z0-9._+-]{0,249}\.conf"
)
_MAIN_CONFIG = "/etc/mkinitcpio.conf"
_CONFIG_DIR = Path("etc/mkinitcpio.conf.d")
_CONFIG_DROPIN = re.compile(r"/etc/mkinitcpio\.conf\.d/([A-Za-z0-9][A-Za-z0-9._+-]{0,249}\.conf)")
_HOOK_NAME = re.compile(r"[A-Za-z0-9_+-][A-Za-z0-9_.+@:-]{0,254}")
_HOOK_ROOTS = {
    role: (Path("etc/initcpio") / directory, Path("usr/lib/initcpio") / directory)
    for role, directory in (("install", "install"), ("runtime", "hooks"), ("post", "post"))
}
_SOURCE_ROOTS = {"etc", "usr", "lib", "bin", "sbin", "boot"}
_SOURCE_COMPONENT = re.compile(r"[A-Za-z0-9_.+@:-]{1,255}")
_FIRMWARE_COMPONENT = re.compile(r"[A-Za-z0-9_.+-]{1,255}")
_FIRMWARE_ROOTS = (Path("usr/lib/firmware/updates"), Path("usr/lib/firmware"))


def _valid_file_row(row):
    return (
        isinstance(row, list) and len(row) == 3 and all(isinstance(value, str) for value in row)
        and _HASH.fullmatch(row[1]) is not None and _MODE.fullmatch(row[2]) is not None
        and not int(row[2], 8) & 0o022
    )


def _normalize(lookups, files):
    if not isinstance(lookups, list) or not lookups or not isinstance(files, list):
        raise UnknownArtifacts("The systemd input report has no usable lookup inventory.")
    units = set()
    for unit in lookups:
        if not isinstance(unit, str) or _UNIT.fullmatch(unit) is None:
            raise UnknownArtifacts("The systemd input report contains an unsupported unit name.")
        units.add(unit)

    seen = {}
    for row in files:
        if not _valid_file_row(row):
            raise UnknownArtifacts("The systemd input report contains a malformed file observation.")
        path = row[0]
        match = _FILE.fullmatch(path)
        if match is None or match[1] not in units:
            raise UnknownArtifacts("The systemd input report contains an unsupported file observation.")
        if seen.setdefault(path, row) != row:
            raise UnknownArtifacts("The systemd input report contains conflicting file observations.")
    return {"lookups": sorted(units), "files": [seen[path] for path in sorted(seen)]}


def _version_order(names):
    if len(names) < 2:
        return names
    # Match mkinitcpio's native version ordering. Distinct basenames that
    # compare equal would let enumeration order choose which config is read.
    stream = ("\0".join(names) + "\0").encode("ascii")
    try:
        result = subprocess.run(
            ("/usr/bin/sort", "-zVu"), input=stream, capture_output=True,
            env={"LC_ALL": "C.UTF-8"}, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise UnknownArtifacts("Could not determine mkinitcpio configuration order.") from error
    if result.stderr or not result.stdout.endswith(b"\0"):
        raise UnknownArtifacts("Could not determine mkinitcpio configuration order.")
    ordered = result.stdout[:-1].decode("ascii").split("\0")
    if len(ordered) != len(names) or set(ordered) != set(names):
        raise UnknownArtifacts("Mkinitcpio configuration names have ambiguous version order.")
    return ordered


def _validate_configuration(rows):
    if (not isinstance(rows, list) or not rows or not _valid_file_row(rows[0])
            or rows[0][0] != _MAIN_CONFIG):
        raise UnknownArtifacts("The input report must start configuration evidence with /etc/mkinitcpio.conf.")

    names = []
    for row in rows[1:]:
        match = _CONFIG_DROPIN.fullmatch(row[0]) if _valid_file_row(row) else None
        if match is None:
            raise UnknownArtifacts("The input report contains an unsupported mkinitcpio configuration.")
        names.append(match[1])
    if _version_order(names) != names:
        raise UnknownArtifacts("Mkinitcpio configuration observations are out of order.")


def _normalize_hooks(rows):
    if not isinstance(rows, list):
        raise UnknownArtifacts("The input report has no usable hook inventory.")
    seen = {}
    post = []
    for row in rows:
        if (not isinstance(row, list) or len(row) != 5 or not _valid_file_row(row[2:])
                or not isinstance(row[0], str) or not isinstance(row[1], str)):
            raise UnknownArtifacts("The input report contains a malformed hook observation.")
        role, name, path, _, mode = row
        if (role not in _HOOK_ROOTS or _HOOK_NAME.fullmatch(name) is None
                or path not in {f"/{directory / name}" for directory in _HOOK_ROOTS[role]}
                or (role == "post" and not int(mode, 8) & 0o111)):
            raise UnknownArtifacts("The input report contains an unsupported hook observation.")
        key = role, name
        if key in seen:
            if role == "post" or seen[key] != row:
                raise UnknownArtifacts("The input report contains conflicting hook observations.")
            continue
        seen[key] = row
        if role == "post":
            post.append(row)
    if not any(role == "install" for role, _ in seen):
        raise UnknownArtifacts("The input report has no usable install-hook inventory.")
    return [seen[key] for key in sorted(seen) if key[0] != "post"] + post


def _supported_source(path):
    if not isinstance(path, str) or not path.startswith("/") or len(path) >= 4096:
        return False
    parts = path[1:].split("/")
    return len(parts) >= 2 and parts[0] in _SOURCE_ROOTS and all(
        part not in (".", "..") and _SOURCE_COMPONENT.fullmatch(part) is not None for part in parts
    )


def _supported_firmware(fragment):
    return isinstance(fragment, str) and len(fragment) < 4096 and all(
        part not in (".", "..") and _FIRMWARE_COMPONENT.fullmatch(part) is not None
        for part in fragment.split("/")
    )


def _matches_firmware(fragment, path):
    if not _supported_source(path):
        return False
    for directory in _FIRMWARE_ROOTS:
        prefix = f"/{directory}/{fragment}"
        if path == prefix or (path.startswith(f"{prefix}.") and "/" not in path[len(prefix):]):
            return True
    return False


def _normalize_stock(sources, firmware):
    if not isinstance(sources, list) or not sources or not isinstance(firmware, list):
        raise UnknownArtifacts("The input report has no usable stock source inventory.")
    files = {}
    for row in sources:
        if (not isinstance(row, list) or len(row) != 4 or not _valid_file_row(row[1:])
                or not _supported_source(row[0]) or not _supported_source(row[1])):
            raise UnknownArtifacts("The input report contains an unsupported source observation.")
        if files.setdefault(row[0], row) != row:
            raise UnknownArtifacts("The input report contains conflicting source observations.")

    lookups = {}
    for row in firmware:
        if not isinstance(row, list) or len(row) != 2 or not _supported_firmware(row[0]):
            raise UnknownArtifacts("The input report contains an unsupported firmware lookup.")
        fragment, selected = row
        if selected != "-" and (not _matches_firmware(fragment, selected) or selected not in files):
            raise UnknownArtifacts("The input report lacks source evidence for selected firmware.")
        if lookups.setdefault(fragment, row) != row:
            raise UnknownArtifacts("The input report contains conflicting firmware observations.")
    return {
        "sources": [files[path] for path in sorted(files)],
        "firmware": [lookups[fragment] for fragment in sorted(lookups)],
    }


def _parse_report(data, *, release, image_hash, require_config, require_hooks, require_stock):
    if len(data) > _REPORT_LIMIT or not data.endswith(b"\n"):
        raise UnknownArtifacts("The systemd input report is incomplete or oversized.")
    try:
        lines = data[:-1].decode("ascii").split("\n")
    except UnicodeDecodeError as error:
        raise UnknownArtifacts("The systemd input report is not ASCII.") from error
    if (not isinstance(release, str) or _RELEASE.fullmatch(release) is None
            or not isinstance(image_hash, str) or _IMAGE_HASH.fullmatch(image_hash) is None
            or lines[0] not in (_HEADER, _CONFIG_HEADER, _HOOKS_HEADER, _STOCK_HEADER)
            or lines[1:3] != [f"kernel\t{release}", f"image\t{image_hash}"]):
        raise UnknownArtifacts("The systemd input report does not match the kernel and image.")
    has_config = lines[0] != _HEADER
    has_hooks = lines[0] in (_HOOKS_HEADER, _STOCK_HEADER)
    has_stock = lines[0] == _STOCK_HEADER
    if require_config and not has_config:
        raise UnknownArtifacts("The input report has no build configuration evidence.")
    if require_hooks and not has_hooks:
        raise UnknownArtifacts("The input report has no build hook evidence.")
    if require_stock and not has_stock:
        raise UnknownArtifacts("The input report has no stock build input evidence.")

    lookups = []
    files = []
    configuration = []
    hooks = []
    sources = []
    firmware = []
    for line in lines[3:]:
        kind, *fields = line.split("\t")
        if kind == "lookup" and len(fields) == 1:
            lookups.append(fields[0])
        elif kind == "file" and len(fields) == 3:
            files.append(fields)
        elif has_config and kind == "config" and len(fields) == 3:
            configuration.append(fields)
        elif has_hooks and kind == "hook" and len(fields) == 5:
            hooks.append(fields)
        elif has_stock and kind == "source" and len(fields) == 4:
            sources.append(fields)
        elif has_stock and kind == "firmware" and len(fields) == 2:
            firmware.append(fields)
        else:
            raise UnknownArtifacts("The systemd input report contains an unknown observation.")
    evidence = _normalize(lookups, files)
    if has_config:
        _validate_configuration(configuration)
        evidence["configuration"] = configuration
    if has_hooks:
        evidence["hooks"] = _normalize_hooks(hooks)
    if has_stock:
        evidence.update(_normalize_stock(sources, firmware))
    return evidence


@contextmanager
def _trusted_regular(path):
    if path.resolve(strict=True) != path:
        raise UnknownArtifacts(f"Systemd input evidence uses a symlink: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != _ROOT_UID or before.st_mode & 0o022:
            raise UnknownArtifacts(f"Systemd input evidence is not a protected regular file: {path}")
        yield stream, stat.S_IMODE(before.st_mode)
        after = path.lstat()
        if (not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns
                or before.st_size != after.st_size or path.resolve(strict=True) != path):
            raise UnknownArtifacts(f"Systemd input evidence changed during inspection: {path}")


def read_report(path, *, release, image_hash, require_config=False, require_hooks=False, require_stock=False):
    """Read a report from the verified installer workspace for this image."""
    try:
        directory = _directory_state(path.parent)
        with _trusted_regular(path) as (stream, _):
            data = stream.read(_REPORT_LIMIT + 1)
        if directory is None or _directory_state(path.parent) != directory:
            raise UnknownArtifacts("The systemd input report workspace changed during inspection.")
    except (OSError, RuntimeError) as error:
        raise UnknownArtifacts(f"Could not open or read the systemd input report: {path}") from error
    return _parse_report(data, release=release, image_hash=image_hash,
                         require_config=require_config, require_hooks=require_hooks, require_stock=require_stock)


def _directory_state(path):
    try:
        status = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != _ROOT_UID or status.st_mode & 0o022:
        raise UnknownArtifacts(f"Build input discovery uses an unsupported directory: {path}")
    return status.st_dev, status.st_ino, status.st_ctime_ns


def _check_directory(root, relative, states):
    # Include absent directories in the final check so appearance during a scan
    # cannot turn an incomplete enumeration into a verified empty result.
    path = root
    for part in relative.parts:
        path /= part
        if path not in states:
            states[path] = _directory_state(path)
        if states[path] is None:
            return None
    return path


def _file_observation(root, path):
    with _trusted_regular(path) as (stream, mode):
        checksum = file_digest(stream, "sha256").hexdigest()
    return [f"/{path.relative_to(root).as_posix()}", checksum, format(mode, "o")]


def _observed_files(root, units, states):
    observed = []
    for prefix in _ROOTS:
        for unit in units:
            directory = _check_directory(root, prefix / f"{unit}.d", states)
            if directory is None:
                continue
            for path in directory.iterdir():
                # The pinned shell hook uses nullglob and the ordinary
                # *.conf pattern, which omits names beginning with a dot.
                if path.name.startswith(".") or not path.name.endswith(".conf"):
                    continue
                if _FILE.fullmatch(f"/{path.relative_to(root).as_posix()}") is None:
                    raise UnknownArtifacts("Systemd discovery found an unsupported drop-in path.")
                observed.append(_file_observation(root, path))
    return observed


def _observed_configuration(root, states):
    if _check_directory(root, Path("etc"), states) is None:
        raise UnknownArtifacts("Mkinitcpio configuration directory is unavailable.")
    observed = [_file_observation(root, root / _MAIN_CONFIG.lstrip("/"))]

    directory = _check_directory(root, _CONFIG_DIR, states)
    if directory is None:
        return observed
    names = []
    for path in directory.iterdir():
        # The configuration search uses find -name '*.conf', including dot
        # names. Refuse candidates outside the prototype's supported grammar.
        if path.name.endswith(".conf"):
            if _CONFIG_DROPIN.fullmatch(f"/{path.relative_to(root).as_posix()}") is None:
                raise UnknownArtifacts("Mkinitcpio found an unsupported configuration drop-in.")
            names.append(path.name)
    return observed + [_file_observation(root, directory / name) for name in _version_order(names)]


def _path_identity(status):
    return status.st_dev, status.st_ino, status.st_ctime_ns, status.st_mode, status.st_size


def _hook_path_state(path):
    """Pin lookup candidates, including masks and missing paths, across replay."""
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISLNK(before.st_mode):
        return _path_identity(before), _path_identity(before)
    try:
        target = path.stat()
    except FileNotFoundError:
        return _path_identity(before), None
    return _path_identity(before), _path_identity(target)


def _named_hooks(root, directories, names, role, candidates):
    if not names:
        return []
    for directory in directories:
        for name in names:
            path = directory / name
            candidates[path] = _hook_path_state(path)

    search_path = ":".join(str(directory) for directory in directories)
    try:
        result = subprocess.run(
            ("/usr/bin/bash", "--noprofile", "--norc", "-c",
             'for name; do builtin type -P -- "$name" || exit 1; done', "bash", *names),
            env={"LC_ALL": "C", "PATH": search_path}, capture_output=True,
            stdin=subprocess.DEVNULL, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise UnknownArtifacts(f"Could not replay mkinitcpio {role} hook lookup.") from error
    selected = result.stdout.splitlines(keepends=True)
    if result.stderr or len(selected) != len(names):
        raise UnknownArtifacts(f"Could not replay mkinitcpio {role} hook lookup.")

    observed = []
    for name, line in zip(names, selected, strict=True):
        path = next((directory / name for directory in directories
                     if line == os.fsencode(directory / name) + b"\n"), None)
        if path is None:
            raise UnknownArtifacts(f"Mkinitcpio {role} hook lookup returned an unsupported path.")
        observed.append([role, name, *_file_observation(root, path)])
    return observed


def _post_hooks(root, directories, candidates):
    observed = []
    seen = set()
    for directory in directories:
        if directory is None:
            continue
        for path in sorted(directory.iterdir(), key=lambda entry: os.fsencode(entry.name)):
            name = path.name
            if name.startswith(".") or name in seen:
                continue
            state = candidates[path] = _hook_path_state(path)
            if state[1] is None:
                continue
            # The first existing basename hides later candidates even if the
            # first file lacks the executable bit.
            seen.add(name)
            if not os.access(path, os.X_OK, effective_ids=True):
                continue
            if _HOOK_NAME.fullmatch(name) is None:
                raise UnknownArtifacts("Mkinitcpio found an unsupported post hook name.")
            observed.append(["post", name, *_file_observation(root, path)])
    return observed


def _observed_hooks(root, expected, states):
    if ":" in str(root):
        raise UnknownArtifacts("The mkinitcpio hook replay root contains a PATH separator.")
    candidates = {}
    observed = []
    for role, prefixes in _HOOK_ROOTS.items():
        directories = [_check_directory(root, prefix, states) for prefix in prefixes]
        if role == "post":
            observed.extend(_post_hooks(root, directories, candidates))
        else:
            names = [name for entry_role, name, *_ in expected if entry_role == role]
            observed.extend(_named_hooks(root, [root / prefix for prefix in prefixes], names, role, candidates))

    if any(_hook_path_state(path) != state for path, state in candidates.items()):
        raise UnknownArtifacts("Mkinitcpio hook candidates changed during inspection.")
    return _normalize_hooks(observed)


def _resolve_source(root, original, states, aliases):
    # Resolve guest-absolute links beneath the replay root, including the
    # /lib and /bin package aliases. Path.resolve() would follow an absolute
    # link into the host when the replay root is a test fixture.
    remaining = deque(original[1:].split("/"))
    resolved = []
    hops = 0
    while remaining:
        component = remaining.popleft()
        if component in ("", "."):
            continue
        if component == "..":
            if not resolved:
                raise UnknownArtifacts("A mkinitcpio source alias escapes the verification root.")
            resolved.pop()
            continue
        if (_SOURCE_COMPONENT.fullmatch(component) is None
                or (not resolved and component not in _SOURCE_ROOTS)):
            raise UnknownArtifacts("Mkinitcpio source alias resolves outside the supported roots.")

        path = root.joinpath(*resolved, component)
        status = path.lstat()
        if stat.S_ISLNK(status.st_mode):
            hops += 1
            if hops > 40 or status.st_uid != _ROOT_UID:
                raise UnknownArtifacts("Mkinitcpio source alias is not protected or has too many links.")
            target = os.readlink(path)
            snapshot = _path_identity(status), target
            if aliases.setdefault(path, snapshot) != snapshot:
                raise UnknownArtifacts("Mkinitcpio source aliases changed during inspection.")
            if target.startswith("/"):
                resolved.clear()
            remaining.extendleft(reversed(target.split("/")))
        else:
            if remaining and path not in states:
                states[path] = _directory_state(path)
            resolved.append(component)

    path = root.joinpath(*resolved)
    if not _supported_source(f"/{path.relative_to(root).as_posix()}"):
        raise UnknownArtifacts("Mkinitcpio source alias resolves outside the supported roots.")
    return path


def _check_sources(root, expected, states):
    aliases = {}
    files = {}
    for original, resolved, checksum, mode in expected:
        path = _resolve_source(root, original, states, aliases)
        if path != root / resolved.lstrip("/"):
            raise UnknownArtifacts("Mkinitcpio source path or content changed since the build.")
        if path not in files:
            before = _path_identity(path.lstat())
            files[path] = before, _file_observation(root, path)
        if files[path][1] != [resolved, checksum, mode]:
            raise UnknownArtifacts("Mkinitcpio source path or content changed since the build.")

    if any((_path_identity(path.lstat()), os.readlink(path)) != snapshot
           for path, snapshot in aliases.items()):
        raise UnknownArtifacts("Mkinitcpio source aliases changed during inspection.")
    if any(_path_identity(path.lstat()) != before for path, (before, _) in files.items()):
        raise UnknownArtifacts("Mkinitcpio source files changed during inspection.")


def _check_firmware(root, expected, states):
    if not expected:
        return
    for fragment, _ in expected:
        for prefix in _FIRMWARE_ROOTS:
            parent = _check_directory(root, (prefix / fragment).parent, states)
            if parent is not None and not os.access(parent, os.R_OK | os.X_OK, effective_ids=True):
                raise UnknownArtifacts("A mkinitcpio firmware search directory is unreadable.")

    # Use the native first-line selection for the validated fragments. The
    # fixed paths are relative to the replay root, never the host filesystem.
    script = r'''
shopt -s extglob
for fragment; do
    selected=-
    for dir in usr/lib/firmware/updates usr/lib/firmware; do
        if IFS= read -r match < <(compgen -G "$dir/$fragment?(.*)"); then
            selected=/$match
            break
        fi
    done
    printf '%s\0' "$selected"
done
'''
    try:
        result = subprocess.run(
            ("/usr/bin/bash", "--noprofile", "--norc", "-c", script, "bash",
             *(fragment for fragment, _ in expected)),
            cwd=root, env={"LC_ALL": "C"}, capture_output=True,
            stdin=subprocess.DEVNULL, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise UnknownArtifacts("Could not replay mkinitcpio firmware lookup.") from error
    selected = b"".join(path.encode("ascii") + b"\0" for _, path in expected)
    if result.stderr or not result.stdout.endswith(b"\0"):
        raise UnknownArtifacts("Could not replay mkinitcpio firmware lookup.")
    if result.stdout != selected:
        raise UnknownArtifacts("Mkinitcpio firmware selection changed since the build.")


def check_report(evidence, *, root=Path("/")):
    """Replay the producer's input queries within the guarded profile."""
    has_config = isinstance(evidence, dict) and "configuration" in evidence
    has_hooks = isinstance(evidence, dict) and "hooks" in evidence
    has_stock = isinstance(evidence, dict) and ("sources" in evidence or "firmware" in evidence)
    keys = {"lookups", "files"}
    if has_config:
        keys.add("configuration")
    if has_hooks and has_config:
        keys.add("hooks")
    if has_stock and has_hooks and has_config:
        keys.update(("sources", "firmware"))
    if not isinstance(evidence, dict) or evidence.keys() != keys:
        raise UnknownArtifacts("The stored systemd input evidence is malformed.")
    expected = _normalize(evidence["lookups"], evidence["files"])
    if has_config:
        _validate_configuration(evidence["configuration"])
    expected_hooks = _normalize_hooks(evidence["hooks"]) if has_hooks else None
    expected_stock = _normalize_stock(evidence["sources"], evidence["firmware"]) if has_stock else None
    try:
        if root.resolve(strict=True) != root:
            raise UnknownArtifacts("The systemd input replay root uses a symlink.")
        states = {root: _directory_state(root)}
        current = _normalize(expected["lookups"], _observed_files(root, expected["lookups"], states))
        if has_config and _observed_configuration(root, states) != evidence["configuration"]:
            raise UnknownArtifacts("Mkinitcpio configuration membership, order, or content changed since the build.")
        if expected_hooks is not None and _observed_hooks(root, expected_hooks, states) != expected_hooks:
            raise UnknownArtifacts("Mkinitcpio hook selection, order, or content changed since the build.")
        if expected_stock is not None:
            _check_firmware(root, expected_stock["firmware"], states)
            _check_sources(root, expected_stock["sources"], states)
        if any(_directory_state(path) != state for path, state in states.items()):
            raise UnknownArtifacts("Build input directories changed during inspection.")
    except (OSError, RuntimeError) as error:
        raise UnknownArtifacts("Could not inspect the recorded build inputs.") from error
    if current != expected:
        raise UnknownArtifacts("Systemd drop-in membership or content changed since the build.")
