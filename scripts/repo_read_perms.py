#!/usr/bin/env python3
"""Make the kit's files readable by its containers, whatever umask the clone was made under.

The kit's containers run as non-root users and read the repository through bind mounts (catalog/, tools/, fixtures/,
gitops/, manifests/, ...). A clone made under a restrictive umask (for example 077) leaves those files 0600 and
directories 0700, and the Catalog import then fails with "Permission denied". This adds read permission for everyone
(and search permission on directories) to every file and directory in the repository, except secrets/ (credentials,
which stay owner-only), .git/ and run/.

Usage: repo_read_perms.py REPO_ROOT      prints how many paths it changed
"""
import os
import stat
import sys

SKIP = {"secrets", ".git", "run"}


def fix(root):
    changed = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath == root:
            dirnames[:] = [d for d in dirnames if d not in SKIP]
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            if os.path.islink(path):
                continue
            mode = os.stat(path).st_mode
            want = mode | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
            if stat.S_ISDIR(mode):
                want |= stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
            if want != mode:
                os.chmod(path, stat.S_IMODE(want))
                changed += 1
    root_mode = os.stat(root).st_mode
    root_want = root_mode | stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    if root_want != root_mode:
        os.chmod(root, stat.S_IMODE(root_want))
        changed += 1
    return changed


if __name__ == "__main__":
    print(fix(os.path.abspath(sys.argv[1])))
