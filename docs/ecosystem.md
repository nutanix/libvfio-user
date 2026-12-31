vfio-user and libvfio-user ecosystem
====================================

vfio-user and libvfio-user are used for all sorts of purposes, from storage
virtualization to GPU and AI accelerator emulation, networking, and hardware
simulation. The list below is non-exhaustive and some descriptions may be
inaccurate; contributions and additions are welcome via
[discussion #962](https://github.com/nutanix/libvfio-user/discussions/962).

Storage & NVMe
--------------

* [Virtual NVMe (vNVMe) in SPDK](https://spdk.io/news/2021/05/04/vfio-user/):
  the raison d'être of vfio-user and libvfio-user.
* [vfio-user-kvssd](https://github.com/safl/vfio-user-kvssd): emulator of an
  NVMe PCIe controller with a single namespace supporting the Key-Value
  Command-Set (KVS), encapsulated in a userspace process behind a vfio-user
  interface.
* [For whom the door-bell tolls](https://ceph.io/en/news/blog/2026/for-whom-the-door-bell-tolls/):
  Ceph uses vfio-user to expose SPDK-emulated NVMe controllers backed by Ceph
  RADOS/RBD storage to QEMU guests, enabling guest applications (including
  GPU-initiated I/O through ROCm XIO) to access Ceph storage through a virtual
  PCIe NVMe device.
* [Is Bare-metal I/O Performance with User-defined Storage Drives Inside VMs Possible? Benchmarking libvfio-user vs. Common Storage Virtualization Configurations](https://dl.acm.org/doi/pdf/10.1145/3578353.3589544):
  benchmarks vfio-user with SPDK exposing a userspace NVMe storage backend to
  QEMU/KVM VMs against bare-metal NVMe and PCIe passthrough using fio and
  RocksDB.

GPUs & AI Accelerators
----------------------

* [Caraxes](https://github.com/silasmue/Caraxes): exposes a synthetic NVIDIA
  GPU to Cloud Hypervisor guests, allowing them to run unmodified NVIDIA
  drivers without GPU passthrough or SR-IOV; its Rust-based vfio-user server
  emulates the GPU System Processor (GSP) and PCIe interfaces.
* [cosim-gpu](https://github.com/cosim-gpu/cosim-gpu): exposes simulated AMD
  MI300X GPUs from separate gem5 or QEMU device-model processes to virtual
  machines.
* [Cnuas](https://cnuas.io/availability) *(status: under development, not
  publicly released)*: developing standalone vfio-user servers to emulate PCIe
  network and GPU devices (CnuasNIC and CnuasGPU) for its AI/HPC rack-scale
  simulation platform.
* [GVSoC](https://github.com/gvsoc/gvsoc-pulp): connects simulated PULP-based
  PCIe accelerators to QEMU guests.
* [Mock PCIe Accelerator](https://github.com/fabiendupont/mock-device): emulates
  PCIe accelerators for Kubernetes DRA testing.
* [ROCm rocJITsu](https://github.com/ROCm/rocm-systems): exposes simulated AMD
  GPUs to QEMU guests.

Networking & RDMA
-----------------

* [rocm-ernic](https://github.com/ROCm/rocm-ernic): emulates an AMD Pensando
  RDMA NIC in userspace and exposes it as a PCIe device to VMs, with software
  backends including loopback and TCP/IP.
* [uet-ref-prov](https://github.com/ultraethernet/uet-ref-prov): the Ultra
  Ethernet Consortium's UET reference implementation emulates a PCIe network
  device and exposes it to QEMU guests for testing UET kernel drivers and
  libibverbs providers.
* [vMux](https://github.com/vmuxIO/vmuxIO): NIC emulation, mediation, and
  passthrough outside QEMU.

PCIe Simulation, Hardware Testing & FPGA
----------------------------------------

* [openCologne-PCIE](https://github.com/chili-chips/openCologne-PCIE): exposes
  a Verilator-simulated FPGA PCIe endpoint to a QEMU Linux guest for driver
  development and automated testing.
* [PcieCosim](https://github.com/4zo4/PcieCosim): connects a QEMU VM to a
  Verilator-simulated PCIe endpoint for hardware and driver testing.
* [PCILeechGen](https://github.com/sercanarga/PCILeechGen): emulates PCIe
  devices for testing against QEMU guests.
* [qemu-ntb](https://oguzhankynk.github.io/qemu-ntb/): implements a virtual
  PCIe Non-Transparent Bridge (NTB) in a separate userspace server (`ntbd`),
  exposing it to unmodified QEMU instances.
* [qemu-PCIe-AI](https://github.com/intergalaktik/qemu-PCIe-AI): connects QEMU
  guests to simulated PCIe hardware.

General Virtualization, Graphics & USB
--------------------------------------

* dpio-af *(status: presented at KVM Forum 2026, not open-sourced yet)*: exposes
  software-emulated PCIe devices to a VM through a separate process, allowing
  the same device implementation to run on the host or be offloaded to a DPU.
* [Multi-process QEMU](https://www.qemu.org/docs/master/devel/multi-process.html)
  *(odd fixes only)*.
* [qdev-host](https://github.com/rdmitry0911/qdev-host): runs PCIe device
  emulators as separate, dynamically loadable plugins outside an unmodified
  QEMU process (initially a hot-pluggable virtual graphics adapter).
* [usbvfiod](https://github.com/cyberus-technology/usbvfiod): exposes a virtual
  xHCI USB controller to Cloud Hypervisor VMs in Rust, enabling host USB device
  passthrough and runtime hotplug.
path: docs/ecosystem.md