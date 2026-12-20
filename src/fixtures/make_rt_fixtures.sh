#!/bin/sh
# Rebuilds the realtime fixtures: rt_data.pack.zst (the data device) and rt_dev.pack.zst (the realtime device, 64 MiB,
# realtime extents of 4 blocks). A file is made realtime with `chattr +r` while it is empty. Needs root, xfsprogs,
# python3, zstd and a kernel that mounts XFS: wsl.exe -u root -- sh make_rt_fixtures.sh <out dir> <sha256 list>
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here}
sums=${2:-/dev/null}
work=$(mktemp -d)
mkdir -p "$work/mnt"
cd "$work"
truncate -s 300m data.img
truncate -s 64m rt.img
mkfs.xfs -f -q -L atlasrt -r rtdev="$work/rt.img",extsize=16k data.img
rtl=$(losetup -f --show rt.img)
mount -o loop,rtdev="$rtl" data.img mnt
(
    cd mnt
    rtfile() { : > "$1"; xfs_io -c "chattr +r" "$1"; }
    pattern() { python3 -c 'import sys; n, k = int(sys.argv[1]), int(sys.argv[2]); sys.stdout.buffer.write(bytes((i * k + 3) % 251 for i in range(n)))' "$1" "$2"; }
    rtfile small.txt; printf 'hello realtime\n' > small.txt
    rtfile big.bin; pattern 200000 11 > big.bin
    rtfile pat.bin; pattern 1000000 7 > pat.bin
    rtfile sparse.bin; truncate -s 5m sparse.bin
    printf 'tail' | dd of=sparse.bin bs=1 seek=4194304 conv=notrunc 2>/dev/null
    rtfile unwritten.bin; fallocate -l 1m unwritten.bin
    printf 'head' | dd of=unwritten.bin bs=1 conv=notrunc 2>/dev/null
    rtfile empty
    echo plain data > plain.txt
    mkdir sub; echo nested > sub/n.txt
    sync
    find . -type f | sort | xargs sha256sum > "$sums"
)
umount mnt
losetup -d "$rtl"
xfs_repair -n -r "$work/rt.img" data.img | tail -2
python3 "$here/pack.py" data.img data.pack
python3 "$here/pack.py" rt.img rt.pack --raw
zstd -19 -q -f data.pack -o "$out/rt_data.pack.zst"
zstd -19 -q -f rt.pack -o "$out/rt_dev.pack.zst"
[ "$sums" = /dev/null ] || cp data.img rt.img "$(dirname "$sums")/"
cd /
rm -rf "$work"
