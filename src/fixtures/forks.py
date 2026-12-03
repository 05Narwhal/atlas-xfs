# Files whose reverse mappings carry every flag, made by the kernel on a mounted XFS volume: unwritten extents,
# attribute fork extents (remote values), data fork B+tree blocks, and reflink copies of them. File data is zeros.
# Usage: python3 -I forks.py <mount point>
import fcntl
import os
import sys

FICLONE = 0x40049409
root = sys.argv[1]
BLOCK = 4096


def create(name):
    return os.open(os.path.join(root, name), os.O_CREAT | os.O_RDWR, 0o644)


def clone(source, name):
    fd = create(name)
    fcntl.ioctl(fd, FICLONE, source)
    os.close(fd)


# Unwritten extents, one of them cut in three by a write.
fd = create("prealloc")
os.posix_fallocate(fd, 0, 64 * BLOCK)
os.pwrite(fd, bytes(BLOCK), 20 * BLOCK)
os.fsync(fd)
clone(fd, "prealloc.copy")
os.close(fd)

# Every other block: far more extents than an inode holds, so the data fork is a B+tree. Written one at a time so
# nothing is joined.
for name, count in (("holes", 600), ("holes2", 300)):
    fd = create(name)
    for i in range(count):
        os.pwrite(fd, bytes(BLOCK), 2 * i * BLOCK)
        if i % 50 == 49:
            os.fsync(fd)
    os.fsync(fd)
    if name == "holes":
        clone(fd, "holes.copy")
    os.close(fd)

# Preallocated pieces in a B+tree fork: unwritten records between written ones.
fd = create("holes.prealloc")
for i in range(200):
    os.posix_fallocate(fd, 3 * i * BLOCK, BLOCK)
    if i % 4 == 0:
        os.pwrite(fd, bytes(BLOCK), 3 * i * BLOCK)
os.fsync(fd)
os.close(fd)

# Large attribute values live in blocks of the attribute fork.
fd = create("attrs")
os.close(fd)
path = os.path.join(root, "attrs")
os.setxattr(path, "user.big", bytes(65536))
for i in range(40):
    os.setxattr(path, f"user.mid{i}", bytes(3000))
os.sync()
