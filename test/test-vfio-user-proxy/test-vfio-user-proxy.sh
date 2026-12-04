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
IMAGE=localhost/$NAME:latest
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
        podman machine rm -f "$NAME" 2>/dev/null || true
        podman rmi "$IMAGE" 2>/dev/null || true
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

# shellcheck disable=SC2054
QEMU_ARGS=(
    -machine q35
    -device intel-iommu
    -netdev "user,id=ne2knet,guestfwd=tcp:$IP:$PORT-cmd:$TEMP_DIR/hello-world.sh"
    -device ne2k_pci,netdev=ne2knet
)

QEMU_BIN=qemu-system-x86_64
QEMU_PATH=$(command -v "$QEMU_BIN")

# Make a wrapper script for QEMU that adds the extra parameters.
cat > "$TEMP_DIR/bin/$QEMU_BIN" <<EOF
#!/bin/bash
exec $QEMU_PATH ${QEMU_ARGS[*]} "\$@"
EOF
chmod +x "$TEMP_DIR/bin/$QEMU_BIN"

# Create a podman machine configuration to point to the wrapper script.
cat > "$TEMP_DIR/containers.conf" <<EOF
[engine]
helper_binaries_dir = ["$TEMP_DIR/bin", {append=true}]
EOF

# Build the image on the host, up to the "setup" stage (which sets up the
# nested VM; the "build" stage is built along the way). The context is the
# repo root so the Containerfile can COPY the source.
podman build -t "$IMAGE" -f "$DIR/Containerfile" \
    --ignorefile "$DIR/.containerignore" "$REPO_DIR"

# Create the machine if needed, and start it if it isn't running.
# Starting goes through the wrapper so QEMU gets the extra parameters.
if ! podman machine inspect "$NAME" &>/dev/null; then
    podman --module "$TEMP_DIR/containers.conf" machine init --now "$NAME"
elif [[ $(podman machine inspect --format '{{.State}}' "$NAME") != running ]]; then
    podman --module "$TEMP_DIR/containers.conf" machine start "$NAME"
fi

# Add guest kernel parameters:
podman machine ssh "$NAME" sudo rpm-ostree kargs \
    --append-if-missing=intel_iommu=on \
    --append-if-missing=iommu=pt \
    --append-if-missing=modprobe.blacklist=ne2k_pci
podman machine stop "$NAME"
podman --module "$TEMP_DIR/containers.conf" machine start "$NAME"

# Copy the image from the host into the VM's root storage.
echo "Saving image from $IMAGE"
podman save -o "$TEMP_DIR/image.tar" "$IMAGE"
echo "Copying image into podman machine $NAME"
podman --connection "$NAME-root" load -i "$TEMP_DIR/image.tar"

# Start the proxy and the nested machine. --privileged gives the container
# /dev/vfio and /dev/kvm. The image runs as the non-root "machine" user;
# explicitly added capabilities become its ambient capabilities:
#   SYS_MODULE    modprobe
#   DAC_OVERRIDE  writes to root-owned /sys files, /run and /dev/vfio
#   IPC_LOCK      the proxy pinning memory for DMA
# The VM's /lib/modules is mounted so modprobe can find the VM kernel's
# modules. The VM's /dev is mounted so /dev/vfio/<group>, created when the
# entrypoint binds the card, shows up in the container. NE2K_DEVID, IP and
# PORT are passed as the CMD params.
STATUS=0
podman --connection "$NAME-root" run --rm --privileged \
    --cap-add SYS_MODULE,DAC_OVERRIDE,IPC_LOCK \
    -v /lib/modules:/lib/modules:ro \
    -v /dev:/dev \
    "$IMAGE" "$NE2K_DEVID" "$IP" "$PORT" || STATUS=$?
if (( STATUS != 0 )); then
    echo "FAIL: podman run exited with status $STATUS"
    exit 1
fi

# The nested VM should have replied "hello world" over the pci card.
if grep -qx "hello world" "$TEMP_DIR/hello-world.txt" 2>/dev/null; then
    echo "PASS: got \"hello world\" over the network"
else
    echo "FAIL: expected \"hello world\" got: $(cat "$TEMP_DIR/hello-world.txt" 2>/dev/null || echo "(no file)")"
    exit 1
fi
