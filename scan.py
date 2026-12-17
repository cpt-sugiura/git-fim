#!/usr/bin/env python3
"""Bounded, read-only scanner. Linux, Python 3.6+."""
import hashlib
import json
import os
import resource
import stat
import subprocess
import sys

root, out, issues, excludes, *limits = sys.argv[1:]
max_files, max_total, max_file, max_temp, min_free, max_mem = map(int, limits)
resource.setrlimit(resource.RLIMIT_AS, (max_mem, max_mem))
resource.setrlimit(resource.RLIMIT_FSIZE, (max_temp // 4, max_temp // 4))
excluded = [os.fsencode(x.rstrip('/')) for x in excludes.split(',') if x]
root = os.fsencode(root)
count = total = 0

def skip(p):
    return any(p == x or p.startswith(x + b'/') for x in [b'.git'] + excluded)

def git(*args):
    return subprocess.check_output(['git', '--no-optional-locks', '-C', root] + list(args), stderr=subprocess.DEVNULL)

def budget(size):
    global total
    if size > max_file or total + size > max_total:
        raise ValueError('read budget exceeded')
    total += size

def encode(p):
    return json.dumps(os.fsdecode(p), ensure_ascii=True)

def digest(fd, name, st, tracked, algorithm):
    if stat.S_ISLNK(st.st_mode):
        data = os.readlink(name, dir_fd=fd)
        budget(len(data))
        h = hashlib.new(algorithm if tracked else 'sha256')
        if tracked:
            h.update(b'blob %d\0' % len(data))
        h.update(data)
        return '120000', h.hexdigest()
    if not stat.S_ISREG(st.st_mode):
        return 'special', ''
    budget(st.st_size)
    h = hashlib.new(algorithm if tracked else 'sha256')
    if tracked:
        h.update(b'blob %d\0' % st.st_size)
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or signature(before) != signature(st):
            raise ValueError('file changed during scan')
        remaining = st.st_size
        while remaining:
            data = f.read(min(remaining, 262144))
            if not data:
                raise ValueError('file shrank during scan')
            h.update(data)
            remaining -= len(data)
        if f.read(1) or signature(os.fstat(f.fileno())) != signature(st):
            raise ValueError('file changed during scan')
    return ('100755' if st.st_mode & stat.S_IXUSR else '100644'), h.hexdigest()

def signature(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_uid, s.st_gid)

def run():
    global count
    if git('rev-parse', '--show-toplevel').rstrip(b'\n') != root:
        raise ValueError('target is not repository root')
    head = git('rev-parse', '--verify', 'HEAD').strip()
    algorithm = 'sha1' if len(head) == 40 else 'sha256'
    tree = {}
    # Stream Git tree to avoid unbounded subprocess output.
    with subprocess.Popen(['git', '--no-optional-locks', '-C', root, 'ls-tree', '-rz', head], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            pending = b''
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                parts = (pending + chunk).split(b'\0')
                pending = parts.pop()
                if len(pending) > 65536:
                    raise ValueError('tree entry too large')
                for entry in parts:
                    meta, p = entry.split(b'\t', 1)
                    if skip(p):
                        continue
                    mode, _, oid = meta.decode('ascii').split()
                    if mode == '160000':
                        raise ValueError('unsupported submodule')
                    tree[p] = (mode, oid)
                    if len(tree) > max_files:
                        raise ValueError('tree file limit exceeded')
            if pending or proc.wait():
                raise ValueError('git tree failed')
        finally:
            if proc.poll() is None:
                proc.kill()
    records = []
    errors = []
    dev = os.stat(root).st_dev
    def walk(fd, prefix=b'', depth=0):
        global count
        if depth > 128:
            raise ValueError('directory depth exceeded')
        # scandir(fd) requires Python 3.7+; /proc path supports older Linux Python.
        with os.scandir('/proc/self/fd/%d' % fd) as entries:
            for entry in entries:
                name = os.fsencode(entry.name)
                p = prefix + name
                if skip(p):
                    continue
                count += 1
                if count > max_files:
                    raise ValueError('file/directory count exceeded')
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if st.st_dev != dev:
                    raise ValueError('filesystem boundary encountered')
                expected = tree.pop(p, None)
                if stat.S_ISDIR(st.st_mode):
                    if expected:
                        errors.append('HEAD mismatch: ' + encode(p))
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        if os.fstat(child).st_dev != dev:
                            raise ValueError('filesystem boundary encountered')
                        walk(child, p + b'/', depth + 1)
                    finally:
                        os.close(child)
                    continue
                mode, h = digest(fd, name, st, expected is not None, algorithm)
                if expected:
                    if (mode, h) != expected:
                        errors.append('HEAD mismatch: ' + encode(p))
                else:
                    records.append((p, '%s\t%s\t%o:%d:%d\t%s\n' % (encode(p), mode, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, h)))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        walk(fd)
    finally:
        os.close(fd)
    errors.extend('HEAD missing: ' + encode(p) for p in tree)
    if git('rev-parse', '--verify', 'HEAD').strip() != head:
        raise ValueError('HEAD changed during scan')
    if os.statvfs(os.path.dirname(out)).f_bavail * os.statvfs(os.path.dirname(out)).f_frsize < min_free:
        raise ValueError('low free disk space')
    with open(out, 'w') as f:
        f.write('FORMAT\t3\nCONFIG\t' + hashlib.sha256(root + b'\0' + os.fsencode(excludes)).hexdigest() + '\n')
        for _, line in sorted(records):
            f.write(line)
    with open(issues, 'w') as f:
        for line in sorted(errors):
            f.write(line + '\n')

try:
    run()
except (OSError, ValueError, MemoryError, subprocess.SubprocessError, RecursionError) as exc:
    print('Scan failed: ' + type(exc).__name__ + ': ' + str(exc)[:300], file=sys.stderr)
    sys.exit(2)
