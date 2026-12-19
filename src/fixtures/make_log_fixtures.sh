#!/bin/sh
# Rebuilds the XFS fixtures that carry a log the kernel wrote and never closed (l_*.pack.zst), and leaves the raw images
# under $OUT (default: next to the packs) for xfs_logprint and the other checkers.
# Needs root, xfsprogs, python3, zstd and a kernel that mounts XFS:
# wsl.exe -d kali-linux -u root --exec env OUT=/mnt/x/disk-atlas-testing/y5-l/xfs sh <this file>
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here}
work=$(mktemp -d)
mnt=$work/mnt
mkdir -p "$mnt" "$out"
# l_dirty: files, a folder, a rename, a link and an attribute written, the log flushed, then the filesystem shut
# down, so that it is unmounted without the unmount record: only Linux can replay what is left in the log.
img=$work/l_dirty.img
truncate -s 300m "$img"
mkfs.xfs -f -q -L atlas "$img"
mount -o loop "$img" "$mnt"
mkdir "$mnt/before"
echo kept > "$mnt/before/kept.txt"
sync
mkdir "$mnt/after"
i=0
while [ $i -lt 20 ]; do
    echo "file $i" > "$mnt/after/f$i.txt"
    i=$((i + 1))
done
mv "$mnt/before/kept.txt" "$mnt/after/moved.txt"
ln "$mnt/after/f1.txt" "$mnt/after/hard.txt"
setfattr -n user.note -v hello "$mnt/after/f2.txt"
xfs_io -x -c 'shutdown -f' "$mnt"
umount "$mnt"
cp --sparse=always "$img" "$out/l_dirty.img"
xfs_logprint -t "$img" > "$out/l_dirty.logprint.txt" 2>&1 || true
python3 -I "$here/pack.py" "$img" "$work/l_dirty.pack" --keep-log
zstd -19 -q -f "$work/l_dirty.pack" -o "$here/l_dirty.pack.zst"
# l_clean_*: logs closed the way a real unmount closes them, which the other fixtures never hold (pack.py zeroes
# their log): the reader must call every one of them clean.
clean() { # name, mkfs options...
    name=$1; shift
    truncate -s 300m "$work/$name.img"
    mkfs.xfs -f -q -L atlas "$@" "$work/$name.img"
    # The kernel here does not mount version 4 (crc=0): mkfs alone leaves a closed log.
    case " $* " in *" crc=0 "*) ;; *)
        mount -o loop "$work/$name.img" "$mnt"
        mkdir "$mnt/d"
        echo hello > "$mnt/d/f.txt"
        umount "$mnt" ;;
    esac
    python3 -I "$here/pack.py" "$work/$name.img" "$work/$name.pack" --keep-log
    zstd -19 -q -f "$work/$name.pack" -o "$here/$name.pack.zst"
}
clean l_clean5
clean l_clean5_su -l su=32k
clean l_clean5_4k -s size=4096
clean l_clean4 -m crc=0
clean l_clean4_512 -m crc=0 -b size=512
rm -rf "$work"
