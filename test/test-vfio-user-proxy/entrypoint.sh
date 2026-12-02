#!/bin/bash
#
# Runs inside the test VM. Binds the emulated NIC to vfio-pci, exports it
# with vfio-user-proxy, boots a nested VM with QEMU, to test the NIC.
#
# Usage: entrypoint.sh DEVID
#
set -euo pipefail

cleanup() {
    rm -rf "$TEMP_DIR"
    nohup sh -c "shutdown now" &
}
trap cleanup EXIT

USAGE="usage: entrypoint.sh DEVID"
# Vendor:device ID of the PCI card, e.g. 10ec:8029
DEVID=${1:?$USAGE}
BDF=$(lspci -D -d "$DEVID" | head -1 | awk '{print $1}')

echo "NE2K device $DEVID found at $BDF"

modprobe vfio
modprobe vfio-pci
modprobe vfio_iommu_type1
# Allow vfio on hardware that lacks hardware interrupt remapping support
echo 1 > /sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts

echo vfio-pci > "/sys/bus/pci/devices/$BDF/driver_override"
echo "$BDF" > /sys/bus/pci/drivers_probe

TEMP_DIR=$(mktemp -d)
vfio-user-proxy -v "$TEMP_DIR/proxy.sock" "$BDF" &
while [[ ! -S "$TEMP_DIR/proxy.sock" || ! -e /dev/kvm ]]; do
    sleep 0.1
done

echo "Starting nested VM"
qemu-kvm -cpu host -m 1024 \
    -drive file=/var/lib/libvirt/images/fedora-45.qcow2,format=qcow2 \
    -device '{"driver":"vfio-user-pci","socket":{"type":"unix","path":"'"$TEMP_DIR"'/proxy.sock"}}' \
    --nographic
echo "Nested VM exited"
