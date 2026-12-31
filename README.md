libvfio-user
============

vfio-user is a framework that allows implementing PCI devices in userspace.
Clients (such as [qemu](https://qemu.org)) talk the [vfio-user
protocol](https://www.qemu.org/docs/master/interop/vfio-user.html)
over a UNIX socket to a server. This library, `libvfio-user`, provides an API
for implementing such servers.

![vfio-user example block diagram](docs/libvfio-user.png)

There many different purposes you might put this library to, such as prototyping
novel devices, testing frameworks, implementing alternatives to qemu's device
emulation, adapting a device class to work over a network, etc.

The library abstracts most of the complexity around representing the device.
Applications using libvfio-user provide a description of the device (eg. region and
IRQ information) and as set of callbacks which are invoked by `libvfio-user` when
those regions are accessed.

The device can access client memory buffers (often guest VM memory) via shared
memory or socket messages; the device driver can also allow parts of the virtual
device to be memory mapped by the virtual machine (e.g. the PCI BARs).
See [memory mapping](./docs/memory-mapping.md).

Device interrupts are implemented via eventfd's passed from the client and
registered with the library. `libvfio-user` consumers can then trigger
interrupts by writing to the eventfd. MMIO writes can also be handled in an
efficient way via triggering server-side eventfds.

Building libvfio-user
=====================

Build requirements:

 * `meson` (v0.53.0 or above)
 * `apt install libjson-c-dev libcmocka-dev` or
 * `yum install json-c-devel libcmocka-devel`

The kernel headers are necessary because VFIO structs and defines are reused.

To build:

```
meson build
ninja -C build
```

Finally build your program and link with `libvfio-user.so`.

Using the library
=================

qemu
----

Step-by-step instructions for using `libvfio-user` with `qemu` can be [found
here](docs/qemu.md).

See also [libvirt](docs/libvirt.md).

SPDK
----

SPDK uses `libvfio-user` to implement a virtual NVMe controller: see
[SPDK and libvfio-user](docs/spdk.md) for more details.

Documentation
=============

Further documentation is available in the [docs](docs/) directory:

* [Developing with libvfio-user](docs/develop.md): API overview and notes
  for developers using the library.
* [Ecosystem](docs/ecosystem.md): projects and other uses of vfio-user and
  libvfio-user.
* [Examples](docs/examples.md): the sample servers in the
  [samples](samples/) directory.
* [ioregionfd](docs/ioregionfd.md): background on ioregionfd and shadow
  ioeventfd, including the shadow ioeventfd sample.
* [libvirt](docs/libvirt.md): configuring vfio-user devices in a libvirt
  domain.
* [Accessing memory with libvfio-user](docs/memory-mapping.md): guest DMA
  regions and memory mapping.
* [qemu usage walkthrough](docs/qemu.md): step-by-step instructions for
  using libvfio-user with qemu.
* [Shadow ioeventfd](docs/shadow_ioeventfd.md): reducing the cost of MMIO
  writes in vfio-user.
* [SPDK and libvfio-user](docs/spdk.md): the SPDK virtual NVMe controller
  built on libvfio-user.
* [Testing](docs/testing.md): the test suites and how to run them.
* [Relationship between vfio and vfio-user](docs/vfio.md): how vfio-user
  relates to the kernel VFIO facility.

Developing with the library
===========================

See [Developing with libvfio-user](./docs/develop.md).

Mailing List & Chat
===================

libvfio-user development is discussed in libvfio-user-devel@nongnu.org.
Subscribe here: https://lists.gnu.org/mailman/listinfo/libvfio-user-devel.

We are on Slack at [libvfio-user.slack.com](https://libvfio-user.slack.com)
([invite link](https://join.slack.com/t/libvfio-user/shared_invite/zt-193oqc8jl-a2nKYFZESQMMlsiYHSsAMw));
or IRC at [#qemu on OFTC](https://oftc.net/).

Contributing
============

Contributions are welcome; please file an
[issue](https://github.com/nutanix/libvfio-user/issues/) or
[open a PR](https://github.com/nutanix/libvfio-user/pulls). Anything substantial
is worth discussing with us first.

Please make sure to mark any commits with `Signed-off-by` (`git commit -s`),
which signals agreement with the [Developer Certificate of Origin
v1.1](https://en.wikipedia.org/wiki/Developer_Certificate_of_Origin).

Running `make pre-push` will do the same checks as done in github CI. After
merging, a Coverity scan is also done.

See [Testing](docs/testing.md) for details on how the library is tested.

History
=======

This project was formerly known as "muser", short for "Mediated Userspace
Device". It implemented a proof-of-concept [VFIO mediated
device](https://www.kernel.org/doc/Documentation/vfio-mediated-device.txt) in
userspace.  Normally, VFIO mdev devices require a kernel module; `muser`
implemented a small kernel module that forwarded onto userspace. The old
kernel-module-based implementation can be found in the [kmod
branch](https://github.com/nutanix/muser/tree/kmod).

Talks and Presentations
=======================

Here's a non-exhaustive list of talks and presentations on vfio-user and
libvfio-user:

- [muser: Mediated User Space Device (KVM Forum 2019)](https://www.youtube.com/watch?v=5p4RcGihI6s&list=PLW3ep1uCIRfwwtvUS1Pco6Y0X-5tykpyG&index=34&pp=iAQB)
- [VFIO User - Using VFIO as the IPC Protocol in Multi-process QEMU (KVM Forum 2021)](https://www.youtube.com/watch?v=NBT8rImx3VE)
- [High Performance NVMe Offloading in SPDK Using the New vfio-user Protocol (KVM Forum 2021)](https://www.youtube.com/watch?v=0u2qYEjWLNc&list=PLbzoR-pLrL6q4ZzA4VRpy42Ua4-D2xHUR&index=36&pp=iAQB)
- [libvfio-user: Status Update (KVM Forum 2021)](https://www.youtube.com/watch?v=j6DMYHDL1Z8&list=PLbzoR-pLrL6q4ZzA4VRpy42Ua4-D2xHUR&index=34&pp=iAQB)
- [Live Migrating VFIO, vhost-user, and vfio-user Devices (KVM Forum 2021)](https://www.youtube.com/watch?v=L9B5mYVr3ow&list=PLbzoR-pLrL6q4ZzA4VRpy42Ua4-D2xHUR&index=30&pp=iAQB)
- [Virtualized NVMe Devices with Vfio-User (SPDK Virtual Forum 2021)](https://www.youtube.com/watch?v=VcgnZDXiJls)
- [High Performance NVMe Virtualization with SPDK and vfio-user (SNIA SDC2021)](https://www.youtube.com/watch?v=vXubQC5uaDA&list=PLH_ag5Km-YUbveQ0cD-JD8xP0F-1R98UF&index=66)
- [Virtio Devices Emulation in SPDK Based on Vfio-User Protocol (KVM Forum 2022)](https://www.youtube.com/watch?v=vz2kbCrUZf0&list=PLbzoR-pLrL6qWL3v2KOcvwZ54-w0z5uXV&index=43&pp=iAQB)
- [Shadow ioeventfd: Accelerating MMIO in vfio-user with Kernel-Assisted Dispatch (KVM Forum 2025)](https://www.youtube.com/watch?v=dBllBwdAlL8&list=PLW3ep1uCIRfxwmllXTOA2txfDWN6vUOHp&index=38)
- [Emulating an RDMA NIC in User-Space with vfio-user (SNIA SDC2026)](https://www.youtube.com/watch?v=rz7ivzdRc-k&list=PLIyeEj9TLico&index=74)
- [For Whom the Doorbell Tolls, GPU-Initiated Key-Value Storage on Ceph (Ceph Tech Talk 2026)](https://www.youtube.com/watch?is=2OwKKbj4zmvvA9Jf&v=Z7zuATuBORw&feature=youtu.be)
