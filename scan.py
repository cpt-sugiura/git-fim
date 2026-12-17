#!/usr/bin/env python3
"""Bounded, read-only scanner. Linux, Python 3.6+."""
import hashlib
import json
import os
import resource
import stat
import subprocess
import sys
import tempfile
import time

root, out, issues, excludes, *limits = sys.argv[1:]
max_files, max_total, max_file, max_temp, min_free, max_mem = map(int, limits)
original_as = resource.getrlimit(resource.RLIMIT_AS)
resource.setrlimit(resource.RLIMIT_AS, (min(max_mem, original_as[0]) if original_as[0] != resource.RLIM_INFINITY else max_mem, original_as[1]))

def git_limits():
    resource.setrlimit(resource.RLIMIT_AS, original_as)

git_prefix = ['git', '--no-optional-locks', '-c', 'core.packedGitWindowSize=16m', '-c', 'core.packedGitLimit=32m']
started = time.monotonic()
resource.setrlimit(resource.RLIMIT_FSIZE, (max_temp // 4, max_temp // 4))
excluded = [os.fsencode(x.rstrip('/')) for x in excludes.split(',') if x]
root = os.fsencode(root)
count = total = 0

def skip(p):
    return any(p == x or p.startswith(x + b'/') for x in [b'.git'] + excluded)

def git_failure(args, code, stderr):
    stderr.seek(0)
    detail = stderr.read(4096).decode('utf-8', 'backslashreplace').strip()
    command = ' '.join(os.fsdecode(a) for a in args)
    print('Git failed: %s (exit=%s)' % (command, code), file=sys.stderr)
    print('Git stderr: ' + (ascii(detail) if detail else '(empty)'), file=sys.stderr)
    raise ValueError('git command failed: ' + command)

def git(*args):
    with tempfile.TemporaryFile(dir=os.path.dirname(out)) as stderr:
        try:
            return subprocess.check_output(git_prefix + ['-C', root] + list(args), stderr=stderr, preexec_fn=git_limits)
        except subprocess.CalledProcessError as exc:
            git_failure(args, exc.returncode, stderr)

def budget(size, p, single=True):
    global total
    if single and size > max_file:
        raise ValueError('MAX_FILE_SIZE_MB exceeded: file=%s size=%d limit=%d bytes' % (display(p), size, max_file))
    if total + size > max_total:
        raise ValueError('MAX_TOTAL_READ_MB exceeded: file=%s processed=%d next=%d limit=%d bytes' % (display(p), total, size, max_total))
    total += size

def encode(p):
    return json.dumps(os.fsdecode(p), ensure_ascii=True)

def display(p):
    return json.dumps(os.fsdecode(p), ensure_ascii=False).encode('utf-8', 'backslashreplace').decode('utf-8')

def digest(fd, name, st, tracked, algorithm, p, expected, eol):
    if stat.S_ISLNK(st.st_mode):
        data = os.readlink(name, dir_fd=fd)
        budget(len(data), p)
        h = hashlib.new(algorithm if tracked else 'sha256')
        if tracked:
            h.update(b'blob %d\0' % len(data))
        h.update(data)
        return '120000', h.hexdigest()
    if not stat.S_ISREG(st.st_mode):
        return 'special', ''
    budget(st.st_size, p)
    h = hashlib.new(algorithm if tracked else 'sha256')
    if tracked:
        h.update(b'blob %d\0' % st.st_size)
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode) or signature(before) != signature(st):
            raise ValueError('file changed during scan')
        crlf = 0
        previous = b''
        remaining = st.st_size
        while remaining:
            data = f.read(min(remaining, 262144))
            if not data:
                raise ValueError('file shrank during scan')
            h.update(data)
            if eol:
                crlf += (previous + data).count(b'\r\n')
                previous = data[-1:]
            remaining -= len(data)
        if f.read(1) or signature(os.fstat(f.fileno())) != signature(st):
            raise ValueError('file changed during scan')
        if eol and crlf and h.hexdigest() != expected[1]:
            budget(st.st_size, p, False)
            f.seek(0)
            normalized = hashlib.new(algorithm)
            normalized.update(b'blob %d\0' % (st.st_size - crlf))
            pending = b''
            remaining = st.st_size
            while remaining:
                data = f.read(min(remaining, 262144))
                if not data:
                    raise ValueError('file shrank during normalization: ' + display(p))
                remaining -= len(data)
                data = pending + data
                pending = b'\r' if data.endswith(b'\r') else b''
                if pending:
                    data = data[:-1]
                normalized.update(data.replace(b'\r\n', b'\n'))
            normalized.update(pending)
            if f.read(1) or signature(os.fstat(f.fileno())) != signature(st):
                raise ValueError('file changed during normalization: ' + display(p))
            h = normalized
    return ('100755' if st.st_mode & stat.S_IXUSR else '100644'), h.hexdigest()

def signature(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_uid, s.st_gid)

def crlf_paths(head, tree):
    # Use a temporary index populated from HEAD, never the live index/worktree.
    # No clean/smudge filters are executed by check-attr or read-tree.
    info = git('rev-parse', '--git-path', 'info/attributes').rstrip(b'\n')
    if not os.path.isabs(info):
        info = os.path.join(root, info)
    if os.path.lexists(info) and os.stat(info).st_size:
        raise ValueError('unsupported nonempty Git info/attributes: ' + display(info))
    index = os.path.join(os.path.dirname(out), 'attributes-index')
    env = os.environ.copy()
    env['GIT_INDEX_FILE'] = index
    env['GIT_ATTR_NOSYSTEM'] = '1'
    prefix = git_prefix + ['-c', 'core.attributesFile=/dev/null', '-C', root]
    result = set()
    try:
        with tempfile.TemporaryFile(dir=os.path.dirname(out)) as stderr:
            args = ['read-tree', head]
            rc = subprocess.call(prefix + args, env=env, stderr=stderr, preexec_fn=git_limits)
            if rc:
                git_failure(args, rc, stderr)
            paths = list(tree)
            for offset in range(0, len(paths), 1024):
                batch = paths[offset:offset + 1024]
                args = ['check-attr', '--cached', '-z', '--stdin', 'text', 'eol', 'filter', 'working-tree-encoding', 'ident']
                stderr.seek(0)
                stderr.truncate()
                proc = subprocess.Popen(prefix + args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, preexec_fn=git_limits)
                data, _ = proc.communicate(b'\0'.join(batch) + b'\0')
                if proc.returncode:
                    git_failure(args, proc.returncode, stderr)
                fields = data.split(b'\0')
                if fields.pop() != b'' or len(fields) != len(batch) * 15:
                    raise ValueError('invalid check-attr output')
                for i in range(0, len(fields), 15):
                    p = fields[i]
                    attrs = dict((fields[j+1], fields[j+2]) for j in range(i, i+15, 3))
                    if (attrs[b'eol'] == b'crlf' and attrs[b'text'] in (b'set', b'unspecified')
                            and all(attrs[k] in (b'unspecified', b'unset') for k in (b'filter', b'working-tree-encoding', b'ident'))):
                        result.add(p)
    finally:
        if os.path.exists(index):
            os.unlink(index)
    return result

def run():
    global count
    if git('rev-parse', '--show-toplevel').rstrip(b'\n') != root:
        raise ValueError('target is not repository root')
    head = git('rev-parse', '--verify', 'HEAD').strip()
    algorithm = 'sha1' if len(head) == 40 else 'sha256'
    tree = {}
    # Stream Git tree to avoid unbounded subprocess output.
    with tempfile.TemporaryFile(dir=os.path.dirname(out)) as stderr, subprocess.Popen(['git', '--no-optional-locks', '-C', root, 'ls-tree', '-rz', head], stdout=subprocess.PIPE, stderr=stderr, preexec_fn=git_limits) as proc:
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
            rc = proc.wait()
            if rc:
                git_failure(('ls-tree', '-rz', head), rc, stderr)
            if pending:
                raise ValueError('git tree output ended with incomplete entry')
        finally:
            if proc.poll() is None:
                proc.kill()
    eol_paths = crlf_paths(head, tree)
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
                        errors.append('HEAD mismatch: ' + display(p))
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        if os.fstat(child).st_dev != dev:
                            raise ValueError('filesystem boundary encountered')
                        walk(child, p + b'/', depth + 1)
                    finally:
                        os.close(child)
                    continue
                mode, h = digest(fd, name, st, expected is not None, algorithm, p, expected, p in eol_paths)
                if expected:
                    if (mode, h) != expected:
                        errors.append('HEAD mismatch: ' + display(p))
                else:
                    records.append((p, '%s\t%s\t%o:%d:%d\t%s\n' % (encode(p), mode, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, h)))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        walk(fd)
    finally:
        os.close(fd)
    errors.extend('HEAD missing: ' + display(p) for p in tree)
    if git('rev-parse', '--verify', 'HEAD').strip() != head:
        raise ValueError('HEAD changed during scan')
    if os.statvfs(os.path.dirname(out)).f_bavail * os.statvfs(os.path.dirname(out)).f_frsize < min_free:
        raise ValueError('low free disk space')
    with open(out, 'w') as f:
        f.write('FORMAT\t3\nCONFIG\t' + hashlib.sha256(root + b'\0' + os.fsencode(excludes)).hexdigest() + '\n')
        for _, line in sorted(records):
            f.write(line)
    with open(issues, 'w', encoding='utf-8') as f:
        for line in sorted(errors):
            f.write(line + '\n')
    print('Scan completed: entries=%d, read=%.2f MiB, HEAD issues=%d, elapsed=%.2fs' % (count, total / 1048576, len(errors), time.monotonic() - started), file=sys.stderr)

try:
    run()
except (OSError, ValueError, MemoryError, subprocess.SubprocessError, RecursionError) as exc:
    print('Scan failed: ' + type(exc).__name__ + ': ' + str(exc)[:300], file=sys.stderr)
    sys.exit(2)
