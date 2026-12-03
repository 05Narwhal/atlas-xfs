# One round of churn on a mounted XFS volume: many small files in the root folder (so in AG 0), every second one
# removed, some reflinked, older rounds thinned out. File data is zeros, so packed images stay small.
# Usage: python3 -I churn.py <mount point> <round> <reflink 0|1> <files>
import fcntl
import os
import random
import sys

FICLONE = 0x40049409
root, rnd, reflink, count = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1", int(sys.argv[4])
random.seed(rnd)
names = []
for i in range(count):
    p = os.path.join(root, f"r{rnd}_{i}")
    fd = os.open(p, os.O_CREAT | os.O_WRONLY, 0o644)
    os.write(fd, bytes(4096 * random.choice((1, 1, 1, 2, 3))))
    os.close(fd)
    names.append(p)
os.sync()
for p in names[::2]:
    os.unlink(p)
if reflink:
    for p in names[1 : count // 2 : 2]:
        s = os.open(p, os.O_RDONLY)
        t = os.open(p + ".c", os.O_CREAT | os.O_WRONLY, 0o644)
        fcntl.ioctl(t, FICLONE, s)
        os.close(s)
        os.close(t)
os.sync()
# Older rounds shrink away, so the trees split and merge again.
for f in os.listdir(root):
    if f.startswith(f"r{rnd - 2}_") or (rnd % 3 == 0 and f.startswith(f"r{rnd - 1}_") and random.random() < 0.7):
        os.unlink(os.path.join(root, f))
os.sync()
