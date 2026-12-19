#!/bin/sh
# Rebuilds the XFS fixtures with extended attributes and ACLs in every form (x_attr*.pack.zst), and writes what the
# kernel's tools say of them (getfattr, getfacl, inode numbers) under $OUT.
# Needs root, xfsprogs, acl, attr, python3, zstd and a kernel that mounts XFS:
# wsl.exe -d kali-linux -u root --exec env OUT=/mnt/x/disk-atlas-testing/y5-l/xfs sh <this file>
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here}
work=$(mktemp -d)
mnt=$work/mnt
mkdir -p "$mnt" "$out"
rep() { python3 -c 'import sys; s, n = sys.argv[1], int(sys.argv[2]); print((s * (n // len(s) + 1))[:n], end="")' "$1" "$2"; }

# x_attr5: version 5, made by the kernel. acl.txt and dir carry ACLs; short, leaf, node and remote hold
# attributes in the inode, in one leaf block, in the node form and in blocks of their own.
img=$work/x_attr5.img
truncate -s 300m "$img"
mkfs.xfs -f -q -L atlas "$img"
mount -o loop "$img" "$mnt"
cd "$mnt"
echo x > acl.txt
setfacl -m u:1000:rw,g:50:rx acl.txt
mkdir dir
setfacl -m u:1000:rwx dir
setfacl -d -m u:1000:rwx,g:50:r dir
echo x > short
setfattr -n user.a -v one short
setfattr -n trusted.b -v two short
setfattr -n security.c -v three short
setfattr -n user.empty short
echo x > leaf
i=0
while [ $i -lt 20 ]; do
    setfattr -n user.k$i -v "$(rep "value-$i-" 100)" leaf
    i=$((i + 1))
done
echo x > node
i=0
while [ $i -lt 400 ]; do
    setfattr -n user.n$i -v "$(rep "value-$i-" 40)" node
    i=$((i + 1))
done
setfattr -n user.big -v "$(rep far- 9000)" node
echo x > remote
setfattr -n user.big -v "$(rep big- 60000)" remote
setfattr -n user.small -v tiny remote
sync
getfattr -d -m - -e hex acl.txt dir short leaf node remote > "$out/x_attr5.getfattr.txt"
getfacl -n acl.txt dir > "$out/x_attr5.getfacl.txt"
ls -i > "$out/x_attr5.inodes.txt"
cd /
umount "$mnt"
python3 -I "$here/pack.py" "$img" "$work/x_attr5.pack"
zstd -19 -q -f "$work/x_attr5.pack" -o "$here/x_attr5.pack.zst"
cp --sparse=always "$img" "$out/x_attr5.img"

# x_attr4: version 4, which the kernel here does not mount: mkfs makes the files and xfs_db sets the attributes
# (its values are that many 'v').
img=$work/x_attr4.img
truncate -s 300m "$img"
echo x > "$work/one"
cat > "$work/proto" <<EOF
/
0 0
d--755 0 0
short ---644 0 0 $work/one
leaf ---644 0 0 $work/one
node ---644 0 0 $work/one
remote ---644 0 0 $work/one
\$
EOF
mkfs.xfs -f -q -L atlas -m crc=0 -p "$work/proto" "$img"
set_attr() { xfs_db -x -c "path /$1" -c "attr_set $2 -v $3 $4" "$img"; }
set_attr short -u 3 a
set_attr short -r 3 b
set_attr short -s 5 c
i=0
while [ $i -lt 20 ]; do
    set_attr leaf -u 100 k$i
    i=$((i + 1))
done
i=0
while [ $i -lt 400 ]; do
    set_attr node -u 40 n$i
    i=$((i + 1))
done
set_attr node -u 9000 big
set_attr remote -u 60000 big
set_attr remote -u 4 small
xfs_ncheck "$img" > "$out/x_attr4.inodes.txt"
xfs_repair -n "$img" > "$out/x_attr4.repair.txt" 2>&1
python3 -I "$here/pack.py" "$img" "$work/x_attr4.pack"
zstd -19 -q -f "$work/x_attr4.pack" -o "$here/x_attr4.pack.zst"
cp --sparse=always "$img" "$out/x_attr4.img"
rm -rf "$work"
