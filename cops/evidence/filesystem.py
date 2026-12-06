"""Symlink-safe directory identity checks for local evidence."""

from __future__ import annotations

import os
from pathlib import Path


class SecureDirectoryError(OSError):
    """A directory path could not be opened without following symbolic links."""


def open_directory_no_symlinks(
    path: Path | str,
    *,
    lookup_only: bool = False,
) -> int:
    """Open a directory path without following any symbolic-link component.

    Use a lookup-only descriptor for paths whose final directory permits
    traversal and metadata checks but forbids listing.
    """
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise SecureDirectoryError("symlink-safe directory access requires POSIX O_NOFOLLOW and directory descriptors")

    requested = Path(path)
    if any(component == ".." for component in requested.parts):
        raise SecureDirectoryError("directory path must not contain '..' components")

    absolute = Path(os.path.abspath(os.fspath(requested)))
    if lookup_only and not hasattr(os, "O_PATH"):
        raise SecureDirectoryError("lookup-only directory access requires Linux O_PATH and an existing path")
    access = os.O_PATH if lookup_only else os.O_RDONLY
    flags = access | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = -1
    try:
        descriptor = os.open(absolute.anchor, flags)
        for component in absolute.parts[1:]:
            child = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except OSError as err:
        if descriptor >= 0:
            os.close(descriptor)
        raise SecureDirectoryError(
            f"directory path cannot be accessed without following symbolic links: {absolute}"
        ) from err


def same_directory_identity(opened_fd: int, expected_fd: int) -> bool:
    """Compare a reopened directory with an inode kept open by its caller."""
    opened = os.fstat(opened_fd)
    expected = os.fstat(expected_fd)
    return (opened.st_dev, opened.st_ino) == (expected.st_dev, expected.st_ino)
