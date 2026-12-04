#!/bin/bash
set -euo pipefail

USAGE="usage: entrypoint.sh DEVID IP PORT"
# Vendor:device ID of the PCI card, e.g. 10ec:8029
DEVID=${1:?$USAGE}
# Address the nested VM connects to over the PCI card, e.g. 10.0.2.100 1234
IP=${2:?$USAGE}
PORT=${3:?$USAGE}
BDF=$(lspci -D -d "$DEVID" | head -1 | awk '{print $1}')

echo "NE2K device $DEVID found at $BDF"

modprobe vfio
modprobe vfio-pci
modprobe vfio_iommu_type1
# Allow vfio on hardware that lacks hardware interrupt remapping support
echo 1 > /sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts

echo vfio-pci > "/sys/bus/pci/devices/$BDF/driver_override"
echo "$BDF" > /sys/bus/pci/drivers_probe

QEMU_BIN=qemu-system-$(uname -m)
QEMU_PATH=$(command -v "$QEMU_BIN")

# Make temp directory
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT
mkdir "$TEMP_DIR/bin"

# Make a wrapper script for QEMU that connects the nested VM to the proxy.
cat > "$TEMP_DIR/bin/$QEMU_BIN" <<WRAPPER
#!/bin/bash
exec $QEMU_PATH -device '{"driver":"vfio-user-pci","socket":{"type":"unix","path":"$TEMP_DIR/proxy.sock"}}' "\$@"
WRAPPER
chmod +x "$TEMP_DIR/bin/$QEMU_BIN"

# Create a podman machine configuration to point to the wrapper script.
cat > "$TEMP_DIR/containers.conf" <<CONF
[engine]
helper_binaries_dir = ["$TEMP_DIR/bin", {append=true}]
CONF

vfio-user-proxy -v "$TEMP_DIR/proxy.sock" "$BDF" &

podman --module "$TEMP_DIR/containers.conf" machine start nested

# Talk to the host's guestfwd script over the test device (10.0.2.0/24 is only
# reachable through it): read its line ("hello"), append " world" and send
# it back.
exec podman machine ssh nested '
    exec 3<>/dev/tcp/'"$IP/$PORT"'
    read -r line <&3
    echo "received: $line"
    echo "$line world" >&3
    echo "sent: $line world"
'
