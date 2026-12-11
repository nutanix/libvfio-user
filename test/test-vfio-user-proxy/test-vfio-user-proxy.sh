#!/bin/bash
#
# Test for samples/vfio-user-proxy.c: passes an emulated ne2k_pci
# NIC through the proxy into a nested VM. The Host sends "hello" over the NIC,
# the nested VM appends " world" and sends it back. The test passes if the Host
# receives "hello world" back.
#
# Usage: test/test-vfio-user-proxy/test-vfio-user-proxy.sh [--keep]
#
# The machine and image are removed when the test exits. Pass --keep to keep
# them, e.g. for debugging.
#
set -euo pipefail
NAME=test-vfio-user-proxy-vm
DIR=$(dirname "$(realpath "$0")")
REPO_DIR=$(realpath "$DIR/../..")
NE2K_DEVID=10ec:8029
# Address on the PCI card's network that the nested VM connects to; QEMU's
# guestfwd answers it with hello-world.sh.
IP=10.0.2.100
PORT=1234

KEEP=
case ${1:-} in
    -k|--keep) KEEP=1; shift ;;
    '') ;;
    *)
        echo "usage: $0 [--keep]" >&2
        exit 1
        ;;
esac

# Make temp directory. It's in /var/tmp (on disk) rather than /tmp (RAM)
# because it also holds the saved image, which is several GB.
TEMP_DIR=$(mktemp -d --tmpdir=/var/tmp)
cleanup() {
    rm -rf "$TEMP_DIR"
    if [[ -z "$KEEP" ]]; then
        podman rm "$NAME" 2>/dev/null || true
        podman rmi "$NAME" 2>/dev/null || true
    fi
}
trap cleanup EXIT
mkdir "$TEMP_DIR/bin"

# Script QEMU runs when the nested VM connects to $IP:$PORT over the
# test device. Its output goes to the VM and its input comes from the VM: it
# sends "hello" and writes the VM's reply line to hello-world.txt.
cat > "$TEMP_DIR/hello-world.sh" <<EOF
#!/bin/sh
echo hello
head -n 1 > $TEMP_DIR/hello-world.txt
EOF
chmod +x "$TEMP_DIR/hello-world.sh"

# Build the image on the host, up to the "setup" stage (which sets up the
# nested VM; the "build" stage is built along the way). The context is the
# repo root so the Containerfile can COPY the source
podman build -t "$NAME" -f "$DIR/Containerfile" \
    --build-arg IP="$IP" --build-arg PORT="$PORT" \
    --ignorefile "$DIR/.containerignore" "$REPO_DIR"

# Convert to container then export tar
podman create --name "$NAME" "$NAME"
echo "Exporting container to tar"
podman export "$NAME" -o "$TEMP_DIR/rootfs.tar"
podman rm "$NAME"

# Create the partitioned QCOW2 disk
echo "Converting to QCOW2"
virt-make-fs --format=qcow2 --size=+16M --partition=mbr --type=ext4 "$TEMP_DIR/rootfs.tar" "$TEMP_DIR/vm-disk.qcow2"

# Install GRUB to the virtual disk's MBR
echo "Installing GRUB to the virtual disk"
virt-customize -a "$TEMP_DIR/vm-disk.qcow2" \
    --run-command 'grub2-install /dev/sda && grub2-mkconfig -o /boot/grub2/grub.cfg' \
    --root-password password:password \
    --firstboot-command "/usr/local/bin/entrypoint.sh ${NE2K_DEVID}"

qemu-kvm -cpu host -m 2G \
    -device virtio-iommu-pci \
    -netdev "user,id=ne2knet,guestfwd=tcp:$IP:$PORT-cmd:$TEMP_DIR/hello-world.sh" \
    -device ne2k_pci,netdev=ne2knet \
    -drive "file=$TEMP_DIR/vm-disk.qcow2,format=qcow2" \
    -nographic

# The nested VM should have replied "hello world" over the pci card.
if grep -qx "hello world" "$TEMP_DIR/hello-world.txt" 2>/dev/null; then
    echo "PASS: got \"hello world\" over the network"
else
    echo "FAIL: expected \"hello world\" got: $(cat "$TEMP_DIR/hello-world.txt" 2>/dev/null || echo "(no file)")"
    exit 1
fi
