"""Pin directory identity during traversal and exclusive report creation."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import stat
import sys


def redirected(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def mount_identity(fd: int):
    device = os.fstat(fd).st_dev
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
                mount = next((s.split()[1] for s in info if s.startswith("mnt_id:")), None)
            return device, mount
        except OSError:
            pass
    return device, None


if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    info_ex = kernel.GetFileInformationByHandleEx
    info_ex.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD)

    def win_handle(path: Path, *, directory=False, output=False):
        # OPEN_REPARSE_POINT opens the link itself. Deny write/delete sharing
        # while validating/using it, including every ancestor of the target.
        # FILE_LIST_DIRECTORY participates in share-access checking. An
        # attribute-only handle can coexist with a successful directory rename.
        access = 0x81 if directory else (0x40000000 if output else 0x80000000)
        handle = create(str(path), access, 1, None, 1 if output else 3,
                        0x00200000 | (0x02000000 if directory else 0), None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        attrs = (wintypes.DWORD * 2)()
        if (not info_ex(handle, 9, attrs, ctypes.sizeof(attrs)) or
                attrs[0] & 0x400 or bool(attrs[0] & 0x10) != directory):
            close(handle)
            raise OSError("unsafe file type")
        return handle


def require_child_name(name: str):
    if name in {"", ".", ".."} or os.path.split(name)[0]:
        raise ValueError("single directory entry required")


class Directory:
    def __init__(self, path: Path, fd: int | None):
        self.path = path
        self.fd = fd

    def entries(self):
        return os.scandir(self.path if self.fd is None else self.fd)

    def stat(self, name):
        require_child_name(name)
        return os.stat(self.path / name if self.fd is None else name,
                       dir_fd=self.fd, follow_symlinks=False)

    @contextmanager
    def child(self, name, *, within_root=True):
        if within_root or name != self.path.anchor or self.path != Path(self.path.anchor):
            require_child_name(name)
        path = self.path / name
        if os.name == "nt":
            handle = win_handle(path, directory=True)
            try:
                yield Directory(path, None)
            finally:
                close(handle)
        else:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
            try:
                if within_root and mount_identity(fd) != mount_identity(self.fd):
                    raise OSError("mount boundary")
                yield Directory(path, fd)
            finally:
                os.close(fd)

    def open_file(self, name: str, *, output=False):
        require_child_name(name)
        if os.name == "nt":
            handle = win_handle(self.path / name, output=output)
            try:
                fd = msvcrt.open_osfhandle(handle, os.O_BINARY | (os.O_WRONLY if output else os.O_RDONLY))
            except OSError:
                close(handle)
                raise
        else:
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY if output else os.O_RDONLY
            fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.fd)
        stream = os.fdopen(fd, "wb" if output else "rb")
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise OSError("unsafe file type")
            if os.name != "nt" and mount_identity(fd) != mount_identity(self.fd):
                raise OSError("mount boundary")
        except BaseException:
            stream.close()
            raise
        return stream


def local_path(path: Path) -> Path:
    seen_name = False
    for part in path.parts:
        if part == ".." and seen_name:
            raise ValueError("ambiguous parent traversal")
        if part not in {path.anchor, ".."}:
            seen_name = True
    if os.name == "nt" and (path.drive.startswith("\\") or bool(path.drive) != bool(path.root)):
        raise ValueError("local filesystem path required")
    path = Path(os.path.abspath(path))
    if os.name == "nt":
        if (not path.drive or path.drive.startswith("\\") or
                any(":" in p or p.endswith((" ", ".")) or (
                    os.path.isreserved(p) if hasattr(os.path, "isreserved") else Path(p).is_reserved())
                    for p in path.parts[1:]) or kernel.GetDriveTypeW(str(path.anchor)) == 4):
            raise ValueError("local filesystem path required")
    return path


@contextmanager
def directory_at(path: Path):
    path = local_path(path)
    with ExitStack() as stack:
        anchor = Path(path.anchor)
        root = Directory(anchor, None)
        current = stack.enter_context(root.child(str(anchor), within_root=False))
        for part in path.parts[1:]:
            current = stack.enter_context(current.child(part, within_root=False))
        yield current


def write_report(destination: Path, data: str):
    path = local_path(destination)
    with directory_at(path.parent) as parent:
        with parent.open_file(path.name, output=True) as stream:
            stream.write(data.encode("utf-8"))
