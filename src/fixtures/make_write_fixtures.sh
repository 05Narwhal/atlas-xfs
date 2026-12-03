#!/bin/sh
# Rebuilds the writer's XFS fixtures (w_*.pack.zst). Needs root, xfsprogs, python3, zstd and a kernel that mounts XFS:
# wsl.exe -d kali-linux -u root --exec sh <this file>
set -e
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
mnt=$work/mnt
mkdir -p "$mnt"
pack() { # name
    xfs_repair -n "$work/$1.img" < /dev/null > /dev/null 2>&1
    python3 -I "$here/pack.py" "$work/$1.img" "$work/$1.pack"
    zstd -19 -q -f "$work/$1.pack" -o "$here/$1.pack.zst"
}
make() { # name, mkfs options...
    name=$1; shift
    truncate -s 300m "$work/$name.img"
    mkfs.xfs -f -q -L atlas "$@" "$work/$name.img"
    mount -o loop "$work/$name.img" "$mnt"
    python3 -I "$here/populate.py" "$mnt" tiny
    sync
    umount "$mnt"
    pack "$name"
}
make w_default
make w_plain -m rmapbt=0,reflink=0
make w_sect4k -s size=4096
# w_short: the last AG is shorter than the others, as on most real partitions.
make w_short -d agsize=21000b
# w_churn: churned until AG 0's free list wraps (flfirst > fllast) and its trees have two levels.
img=$work/w_churn.img
truncate -s 300m "$img"
mkfs.xfs -f -q -L atlas "$img"
field() { xfs_db -r -c "agf 0" -c "p $1" "$img" | awk '{print $3}'; }
round=0
while [ $round -lt 2000 ]; do
    round=$((round + 1))
    n=3000
    if [ $round -gt 6 ] && [ "$(field flfirst)" -gt 70 ]; then n=$((100 + round % 7 * 60)); fi
    mount -o loop "$img" "$mnt"
    python3 -I "$here/churn.py" "$mnt" $round 1 $n
    umount "$mnt"
    if [ "$(field fllast)" -lt "$(field flfirst)" ] && [ "$(field bnolevel)" -ge 2 ] \
        && [ "$(field cntlevel)" -ge 2 ] && [ "$(field refcntlevel)" -ge 2 ] && [ $round -ge 6 ]; then
        break
    fi
done
echo "w_churn after $round rounds: $(xfs_db -r -c 'agf 0' -c 'p flfirst fllast flcount' "$img" | tr '\n' ' ')"
pack w_churn
# w_repaired: the same volume with its AG trees rebuilt from scratch by xfs_repair, whose trees are packed fuller and
# shaped differently from the kernel's.
cp --sparse=always "$img" "$work/w_repaired.img"
xfs_repair "$work/w_repaired.img" < /dev/null > "$work/repair.txt" 2>&1
grep '^Phase 5' "$work/repair.txt"
pack w_repaired
# w_forks: reverse mappings with every flag, made by the kernel.
truncate -s 300m "$work/w_forks.img"
mkfs.xfs -f -q -L atlas "$work/w_forks.img"
mount -o loop "$work/w_forks.img" "$mnt"
python3 -I "$here/forks.py" "$mnt"
umount "$mnt"
pack w_forks
rm -rf "$work"
