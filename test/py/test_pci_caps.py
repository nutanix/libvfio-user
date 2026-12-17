#
# Copyright (c) 2021 Nutanix Inc. All rights reserved.
#
# Authors: John Levon <john.levon@nutanix.com>
#
#  Redistribution and use in source and binary forms, with or without
#  modification, are permitted provided that the following conditions are met:
#      * Redistributions of source code must retain the above copyright
#        notice, this list of conditions and the following disclaimer.
#      * Redistributions in binary form must reproduce the above copyright
#        notice, this list of conditions and the following disclaimer in the
#        documentation and/or other materials provided with the distribution.
#      * Neither the name of Nutanix nor the names of its contributors may be
#        used to endorse or promote products derived from this software without
#        specific prior written permission.
#
#  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
#  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
#  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
#  ARE DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY
#  DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
#  (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
#  SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
#  CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
#  LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
#  OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
#  DAMAGE.
#

from unittest.mock import patch
from libvfio_user import *
import ctypes as c
import errno
import pytest

ctx = None


def setup_function(function):
    global ctx

    ctx = vfu_create_ctx(flags=LIBVFIO_USER_FLAG_ATTACH_NB)
    assert ctx is not None
    ret = vfu_setup_device_reset_cb(ctx)
    assert ret == 0
    vfu_setup_device_quiesce_cb(ctx)


def teardown_function(function):
    vfu_destroy_ctx(ctx)


def setup_pci_dev(config_space=True):
    ret = vfu_pci_init(ctx, pci_type=VFU_PCI_TYPE_CONVENTIONAL)
    assert ret == 0
    if config_space:
        ret = vfu_setup_region(ctx, index=VFU_PCI_DEV_CFG_REGION_IDX,
                               size=PCI_CFG_SPACE_SIZE,
                               flags=VFU_REGION_FLAG_RW)
        assert ret == 0


def test_pci_cap_bad_flags():
    """Tests adding a PCI capability with bad VFU_CAP_FLAG_ flags."""
    setup_pci_dev()
    pos = vfu_pci_add_capability(ctx, pos=0, flags=999,
              data=struct.pack("ccHH", to_byte(PCI_CAP_ID_PM), b'\0', 0, 0))
    assert pos == -1
    assert c.get_errno() == errno.EINVAL


def test_pci_cap_no_cb():
    """
    Tests adding a PCI capability VFU_CAP_FLAG_CALLBACK without a callback.
    """
    setup_pci_dev(config_space=False)
    pos = vfu_pci_add_capability(ctx, pos=0, flags=VFU_CAP_FLAG_CALLBACK,
              data=struct.pack("ccHH", to_byte(PCI_CAP_ID_PM), b'\0', 0, 0))
    assert pos == -1
    assert c.get_errno() == errno.EINVAL


def test_pci_cap_unknown_cap():
    """Tests adding an unknown PCI capability."""
    setup_pci_dev()
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
              data=struct.pack("ccHH", b'\x81', b'\0', 0, 0))
    assert pos == -1
    assert c.get_errno() == errno.ENOTSUP


def test_pci_cap_bad_pos():
    """Tests adding a PCI capability at an invalid position."""
    setup_pci_dev()
    pos = vfu_pci_add_capability(ctx, pos=PCI_CFG_SPACE_SIZE, flags=0,
              data=struct.pack("ccHH", to_byte(PCI_CAP_ID_PM), b'\0', 0, 0))
    assert pos == -1
    assert c.get_errno() == errno.EINVAL


@pytest.mark.parametrize(
    "realize, expected_pos",
    [(False, PCI_STD_HEADER_SIZEOF), (True, -1)],
    ids=["before-realize", "after-realize"],
)
def test_pci_cap_add_after_realize(realize, expected_pos):
    setup_pci_dev()
    if realize:
        ret = vfu_realize_ctx(ctx)
        assert ret == 0

    cap = struct.pack("ccHHBB", to_byte(PCI_CAP_ID_PM), b'\0', 0, 0, 0, 0)
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0, data=cap)

    assert pos == expected_pos
    if realize:
        assert c.get_errno() == errno.EINVAL


MSI_CAP = struct.pack("ccHIIIII", to_byte(PCI_CAP_ID_MSI), b'\0', 0, 0, 0, 0,
                      0, 0)
MSIX_CAP = struct.pack("ccHII", to_byte(PCI_CAP_ID_MSIX), b'\0', 0, 0, 0)


@pytest.mark.parametrize("cap, other", [(MSI_CAP, MSIX_CAP),
                                        (MSIX_CAP, MSI_CAP)],
                         ids=["MSI", "MSI-X"])
def test_pci_cap_add_second_msi_msix(cap, other):
    """
    Tests that a second MSI or MSI-X capability is refused, and that a
    function can still have one of each: the PCI Local Bus Specification 3.0,
    6.8.1 and 6.8.2, prohibits more than one MSI and more than one MSI-X
    capability structure per function.
    """
    setup_pci_dev()

    pos = vfu_pci_add_capability(ctx, pos=0, flags=0, data=cap)
    assert pos == PCI_STD_HEADER_SIZEOF

    # at the next free offset, or at a fixed one
    for at in (0, 0x80):
        pos = vfu_pci_add_capability(ctx, pos=at, flags=0, data=cap)
        assert pos == -1
        assert c.get_errno() == errno.EEXIST

    other_pos = vfu_pci_add_capability(ctx, pos=0, flags=0, data=other)
    assert other_pos == PCI_STD_HEADER_SIZEOF + len(cap)

    ret = vfu_realize_ctx(ctx)
    assert ret == 0

    expected = ((cap[0], PCI_STD_HEADER_SIZEOF), (other[0], other_pos))
    for cap_id, at in expected:
        offset = vfu_pci_find_capability(ctx, False, cap_id)
        assert offset == at
        assert vfu_pci_find_next_capability(ctx, False, offset, cap_id) == 0


def __pci_region_cb(ctx, buf, count, offset, is_write):
    if not is_write:
        return read_pci_cfg_space(ctx, buf, count, offset)

    return write_pci_cfg_space(ctx, buf, count, offset)


cap_offsets = (
    PCI_STD_HEADER_SIZEOF,
    PCI_STD_HEADER_SIZEOF + PCI_PM_SIZEOF,
    # NB: note 4-byte alignment of vsc2
    PCI_STD_HEADER_SIZEOF + PCI_PM_SIZEOF + 8,
    0x80,
    0x90,
    0xa0
)


@patch("libvfio_user.pci_region_cb", side_effect=__pci_region_cb)
def test_add_caps(mock_pci_region_cb):
    setup_pci_dev()
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
              data=struct.pack("ccHH", to_byte(PCI_CAP_ID_PM), b'\0', 0, 0))
    assert pos == cap_offsets[0]

    data = b"abc"
    cap = struct.pack("ccc%ds" % len(data), to_byte(PCI_CAP_ID_VNDR), b'\0',
                      to_byte(3 + len(data)), data)
    pos = vfu_pci_add_capability(ctx, pos=0, flags=VFU_CAP_FLAG_READONLY,
                                 data=cap)

    assert pos == cap_offsets[1]

    data = b"Hello world."
    cap = struct.pack("ccc%ds" % len(data), to_byte(PCI_CAP_ID_VNDR), b'\0',
                      to_byte(3 + len(data)), data)

    pos = vfu_pci_add_capability(ctx, pos=0, flags=VFU_CAP_FLAG_CALLBACK,
                                 data=cap)
    assert pos == cap_offsets[2]

    pos = vfu_pci_add_capability(ctx, pos=cap_offsets[3], flags=0, data=cap)
    assert pos == cap_offsets[3]

    pos = vfu_pci_add_capability(ctx, pos=cap_offsets[4], flags=0, data=cap)
    assert pos == cap_offsets[4]

    ret = vfu_realize_ctx(ctx)
    assert ret == 0

    __test_find_caps()

    client = connect_client(ctx)

    __test_pci_cap_write_hdr(client.sock)
    __test_pci_cap_readonly(client.sock)
    # FIXME assignment to PCI config space from callback is ignored
    # Ideally we should ignore this test via pytest command line but this isn't
    # and individual test, and making it one requires a bit of effort.
    if not is_32bit():
        __test_pci_cap_callback(client.sock)
    __test_pci_cap_write_pmcs(client.sock)


def __test_find_caps():
    offset = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_PM)
    assert offset == cap_offsets[0]

    space = get_pci_cfg_space(ctx)

    assert space[offset] == PCI_CAP_ID_PM
    assert space[offset + PCI_CAP_LIST_NEXT] == cap_offsets[1]

    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_PM)
    assert offset == 0

    offset = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_VNDR)
    assert offset == cap_offsets[1]
    assert space[offset] == PCI_CAP_ID_VNDR
    assert space[offset + PCI_CAP_LIST_NEXT] == cap_offsets[2]

    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_PM)
    assert offset == 0

    offset = vfu_pci_find_next_capability(ctx, False, 0, PCI_CAP_ID_VNDR)
    assert offset == cap_offsets[1]
    assert space[offset] == PCI_CAP_ID_VNDR
    assert space[offset + PCI_CAP_LIST_NEXT] == cap_offsets[2]

    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_VNDR)
    assert offset == cap_offsets[2]
    assert space[offset] == PCI_CAP_ID_VNDR
    assert space[offset + PCI_CAP_LIST_NEXT] == cap_offsets[3]

    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_VNDR)
    assert offset == cap_offsets[3]
    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_VNDR)
    assert offset == cap_offsets[4]
    offset = vfu_pci_find_next_capability(ctx, False, offset, PCI_CAP_ID_VNDR)
    assert offset == 0

    # check for invalid offsets

    offset = vfu_pci_find_next_capability(ctx, False, 8192, PCI_CAP_ID_PM)
    assert offset == 0
    assert c.get_errno() == errno.EINVAL

    offset = vfu_pci_find_next_capability(ctx, False, 256, PCI_CAP_ID_PM)
    assert offset == 0
    assert c.get_errno() == errno.EINVAL

    offset = vfu_pci_find_next_capability(ctx, False, 255, PCI_CAP_ID_PM)
    assert offset == 0
    assert c.get_errno() == errno.EINVAL

    offset = vfu_pci_find_next_capability(ctx, False,
                                          PCI_STD_HEADER_SIZEOF +
                                          PCI_PM_SIZEOF + 1,
                                          PCI_CAP_ID_VNDR)
    assert offset == 0
    assert c.get_errno() == errno.ENOENT


def __test_pci_cap_write_hdr(sock):
    # offset of struct cap_hdr
    offset = cap_offsets[0]
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EPERM)


def __test_pci_cap_readonly(sock):
    # start of vendor payload
    offset = cap_offsets[1] + 2
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EPERM)

    # offsetof(struct vsc, data)
    offset = cap_offsets[1] + 3
    payload = read_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                          count=3)
    assert payload == b'abc'


def __test_pci_cap_callback(sock):
    # offsetof(struct vsc, data)
    offset = cap_offsets[2] + 3
    data = b"Hello world."
    payload = read_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                          count=len(data))
    assert payload == data

    data = b"Bye world."
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data)

    payload = read_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                          count=len(data))
    assert payload == data


def __test_pci_cap_write_pmcs(sock):

    # struct pc

    offset = cap_offsets[0] + 3
    data = b'\x01\x02'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EINVAL)

    offset = cap_offsets[0] + 2
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EINVAL)

    offset = cap_offsets[0] + 2
    data = b'\x01\x02'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.ENOTSUP)

    # struct pmcs

    offset = cap_offsets[0] + 5
    data = b'\x01\x02'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EINVAL)

    offset = cap_offsets[0] + 4
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.EINVAL)

    offset = cap_offsets[0] + 4
    data = b'\x01\x02'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data)

    assert get_pci_cfg_space(ctx)[offset:offset+2] == data

    # pmcsr_se
    offset = cap_offsets[0] + 6
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.ENOTSUP)

    # data
    offset = cap_offsets[0] + 7
    data = b'\x01'
    write_region(ctx, sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data, expect=errno.ENOTSUP)


@patch("libvfio_user.reset_cb", return_value=0)
@patch('libvfio_user.quiesce_cb')
def test_pci_cap_write_px(mock_quiesce, mock_reset):
    """
    Tests function level reset.
    """
    setup_pci_dev()
    setup_flrc(ctx)

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    # iflr
    offset = PCI_STD_HEADER_SIZEOF + PCI_EXP_DEVCTL
    data = to_bytes_le(PCI_EXP_DEVCTL_BCR_FLR, 2)
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data)

    mock_quiesce.assert_called_once_with(ctx)
    mock_reset.assert_called_once_with(ctx, VFU_RESET_PCI_FLR)

    # bad access
    for _off in (-1, +1):
        for _len in (-1, +1):
            write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                         offset=offset+_off, count=len(data)+_len, data=data,
                         expect=errno.EINVAL)


@patch('libvfio_user.quiesce_cb')
def test_pci_cap_write_px_no_reset_cb(mock_quiesce):
    """
    FLR must fail if no reset callback exists.
    """

    global ctx

    # recreate context without reset callback
    vfu_destroy_ctx(ctx)

    ctx = vfu_create_ctx(flags=LIBVFIO_USER_FLAG_ATTACH_NB)
    assert ctx is not None

    vfu_setup_device_quiesce_cb(ctx)

    setup_pci_dev()
    setup_flrc(ctx)
    ret = vfu_realize_ctx(ctx)
    assert ret == -1
    assert c.get_errno() == errno.EINVAL


def test_pci_cap_write_msi():
    setup_pci_dev()

    # Set MMC to 100b (16 interrupt vectors)
    mmc = 0b00001000

    # Bad MME with 101b (32 interrupt vectors), over MMC
    mme_bad = 0b01010000
    # Test MME with 100b (16 interrupt vectors)
    mme_good = 0b01000000

    # Test if capability is placed at right offset
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
                                 data=struct.pack("ccHIIIII",
                                                  to_byte(PCI_CAP_ID_MSI),
                                                  b'\0', mmc, 0, 0, 0, 0, 0))
    assert pos == cap_offsets[0]

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    offset = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_MSI)

    # Test if write fails as expected
    # as MME is out of bounds, 111b is over the max of 101b (32 vectors)
    data = b'\xff\xff'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSI_FLAGS,
                 count=len(data), data=data, expect=errno.EINVAL)

    # Test if write fails as expected
    # as MME is over MMC, 101b (32 vectors) > 100b (16 vectors)
    data = to_bytes_le(mme_bad, 2)
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSI_FLAGS,
                 count=len(data), data=data, expect=errno.EINVAL)

    # Test good write, MSI Enable + good MME
    data = to_bytes_le(PCI_MSI_FLAGS_ENABLE | mme_good, 2)
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSI_FLAGS,
                 count=len(data), data=data)

    size_before_flags = PCI_CAP_MSI_SIZEOF - PCI_MSI_FLAGS
    size_after_flags = PCI_CAP_MSI_SIZEOF - PCI_MSI_ADDRESS_LO

    # reset
    data = size_before_flags * b'\x00'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSI_FLAGS,
                 count=len(data), data=data)

    # Check if MMC is still present after reset (since it is RO)
    expected = (to_bytes_le(PCI_CAP_ID_MSI) + b'\x00' +
                to_bytes_le(mmc, 2) + (size_after_flags * b'\x00'))
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=len(expected))
    assert expected == payload


def test_pci_cap_write_msix():
    setup_pci_dev()

    flags = PCI_MSIX_FLAGS_MASKALL | PCI_MSIX_FLAGS_ENABLE
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
                                 data=struct.pack("ccHII",
                                                  to_byte(PCI_CAP_ID_MSIX),
                                                  b'\0', 0, 0, 0))
    assert pos == cap_offsets[0]

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    offset = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_MSIX)

    # write exactly to Message Control: mask all vectors and enable MSI-X
    data = b'\xff\xff'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSIX_FLAGS,
                 count=len(data), data=data)
    data = b'\xff\xff' + to_bytes_le(flags, 2)
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=len(data))
    expected = to_bytes_le(PCI_CAP_ID_MSIX) + b'\x00' + \
        to_bytes_le(PCI_MSIX_FLAGS_MASKALL | PCI_MSIX_FLAGS_ENABLE, 2)
    assert expected == payload

    # reset
    data = b'\x00\x00'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSIX_FLAGS,
                 count=len(data), data=data)
    expected = to_bytes_le(PCI_CAP_ID_MSIX) + b'\x00\x00'
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=len(expected))
    assert expected == payload

    # write 2 bytes to Message Control + 1: mask all vectors and enable MSI-X
    # This looks bizarre, but some versions of QEMU do this.
    data = to_bytes_le(flags >> 8) + b'\xff'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSIX_FLAGS + 1,
                 count=len(data), data=data)
    # read back entire MSI-X
    expected = to_bytes_le(PCI_CAP_ID_MSIX) + b'\x00' + \
        to_bytes_le(flags, 2) + b'\x00\x00\x00\x00' + b'\x00\x00\x00\x00'
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=PCI_CAP_MSIX_SIZEOF)
    assert expected == payload

    # reset with MSI-X enabled
    data = to_bytes_le(PCI_MSIX_FLAGS_ENABLE, 2)
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSIX_FLAGS,
                 count=len(data), data=data)

    # write 1 byte past Message Control, MSI-X should still be enabled
    data = b'\x00'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                 offset=offset + PCI_MSIX_TABLE,
                 count=len(data), data=data)
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset + PCI_MSIX_FLAGS, count=2)
    assert payload == to_bytes_le(PCI_MSIX_FLAGS_ENABLE, 2)


@patch("libvfio_user.pci_region_cb", side_effect=__pci_region_cb)
def test_pci_cap_write_msix_past_end(mock_pci_region_cb):
    """
    A write that starts inside a capability and runs past its end is split at
    the end of the capability: the capability gets only the bytes it has left
    and the rest goes to the config space callback.
    """
    setup_pci_dev()

    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
                                 data=struct.pack("ccHII",
                                                  to_byte(PCI_CAP_ID_MSIX),
                                                  b'\0', 0, 0, 0))
    assert pos == cap_offsets[0]

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    offset = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_MSIX)
    end = offset + PCI_CAP_MSIX_SIZEOF

    # start at the last byte of the capability
    for count in (2, 4, PCI_CAP_MSIX_SIZEOF):
        mock_pci_region_cb.reset_mock()
        write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                     offset=end - 1, count=count, data=b'\xff' * count)
        mock_pci_region_cb.assert_called_once()
        args = mock_pci_region_cb.call_args[0]
        assert (args[2], args[3], args[4]) == (count - 1, end, True)

    # the capability's flags are untouched
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset + PCI_MSIX_FLAGS, count=2)
    assert payload == b'\x00\x00'


def lowest_set_bit(mask):
    """
    Returns mask with only its lowest set bit kept, e.g. 0x0070 -> 0x0010.

    In two's complement, -mask is ~mask + 1: the bits above the lowest set bit
    of mask are inverted and the lowest set bit itself stays set, so
    mask & -mask keeps only that bit. It is the same as
    1 << (ffs(mask) - 1).
    """
    return mask & -mask


def field(mask, value):
    """
    Returns value placed in the register field described by mask.

    mask is the set of bits the field occupies in the register (for example
    PCI_MSI_FLAGS_QSIZE, 0x0070, bits 4-6) and value is the number to store in
    the field, counted from the field's lowest bit. For example,
    field(PCI_MSI_FLAGS_QSIZE, 3) is 0x0030: Multiple Message Enable set to 3,
    meaning 8 vectors.

    Multiplying by lowest_set_bit(mask) shifts value left by the position of
    the field's lowest bit, so this is the same as
    (value << (ffs(mask) - 1)) & mask. value must fit in the field.
    """
    assert value * lowest_set_bit(mask) & ~mask == 0, \
        "value %#x does not fit in mask %#x" % (value, mask)
    return (value * lowest_set_bit(mask)) & mask


# Read-only fields of the MSI and MSI-X capabilities used by the reset tests:
# a reset must leave them alone.
MSI_VECTORS_LOG2 = 3  # 8 vectors
MSI_FLAGS_RO_MASK = (PCI_MSI_FLAGS_QMASK | PCI_MSI_FLAGS_64BIT |
                     PCI_MSI_FLAGS_MASKBIT)
MSI_FLAGS_RO = (field(PCI_MSI_FLAGS_QMASK, MSI_VECTORS_LOG2) |
                PCI_MSI_FLAGS_64BIT | PCI_MSI_FLAGS_MASKBIT)
MSI_PENDING = 0x5  # set by the device, read-only to the client
MSIX_TABLE_SIZE = 8
MSIX_FLAGS_RO = MSIX_TABLE_SIZE - 1  # the field holds N - 1

# Values the client writes to the writable fields; a reset must clear them.
MSI_FLAGS_RW_MASK = PCI_MSI_FLAGS_ENABLE | PCI_MSI_FLAGS_QSIZE
MSI_FLAGS_RW = (PCI_MSI_FLAGS_ENABLE |
                field(PCI_MSI_FLAGS_QSIZE, MSI_VECTORS_LOG2))
MSI_ADDRESS_LO = 0xfee01000
MSI_ADDRESS_HI = 0x00000001
MSI_DATA = 0x4021
MSI_MASK = 0x000000ff
MSIX_FLAGS_RW_MASK = PCI_MSIX_FLAGS_MASKALL | PCI_MSIX_FLAGS_ENABLE
MSIX_FLAGS_RW = MSIX_FLAGS_RW_MASK


def add_msi_msix_caps():
    """
    Adds an MSI capability that is Multiple Message Capable, 64-bit and
    per-vector masking capable, with pending bits set, and an MSI-X capability
    with a table size.
    """
    vfu_pci_add_capability(ctx, pos=0, flags=0,
                           data=struct.pack("<ccHIIHHII",
                                            to_byte(PCI_CAP_ID_MSI), b'\0',
                                            MSI_FLAGS_RO, 0, 0, 0, 0, 0,
                                            MSI_PENDING))
    vfu_pci_add_capability(ctx, pos=0, flags=0,
                           data=struct.pack("<ccHII",
                                            to_byte(PCI_CAP_ID_MSIX), b'\0',
                                            MSIX_FLAGS_RO, 0, 0))


def enable_msi_msix(client):
    """
    Writes the writable MSI and MSI-X fields, checks they read back, and
    returns the offsets of the MSI and MSI-X capabilities.
    """
    msi = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_MSI)
    msix = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_MSIX)

    regs = ((msi + PCI_MSI_FLAGS, MSI_FLAGS_RW, 2, MSI_FLAGS_RO),
            (msi + PCI_MSI_ADDRESS_LO, MSI_ADDRESS_LO, 4, 0),
            (msi + PCI_MSI_ADDRESS_HI, MSI_ADDRESS_HI, 4, 0),
            (msi + PCI_MSI_DATA_64, MSI_DATA, 2, 0),
            (msi + PCI_MSI_MASK_64, MSI_MASK, 4, 0),
            (msix + PCI_MSIX_FLAGS, MSIX_FLAGS_RW, 2, MSIX_FLAGS_RO))

    for offset, value, count, ro in regs:
        client.cfg_write(ctx, offset, value, count)
        assert client.cfg_read(ctx, offset, count) == value | ro

    return msi, msix


def assert_msi_msix_reset(client, msi, msix):
    """
    Checks that the writable MSI and MSI-X fields are cleared and that the
    read-only ones are unchanged.
    """
    flags = client.cfg_read(ctx, msi + PCI_MSI_FLAGS, 2)
    assert flags & MSI_FLAGS_RW_MASK == 0
    assert flags & MSI_FLAGS_RO_MASK == MSI_FLAGS_RO
    assert client.cfg_read(ctx, msi + PCI_MSI_ADDRESS_LO, 4) == 0
    assert client.cfg_read(ctx, msi + PCI_MSI_ADDRESS_HI, 4) == 0
    assert client.cfg_read(ctx, msi + PCI_MSI_DATA_64, 2) == 0
    assert client.cfg_read(ctx, msi + PCI_MSI_MASK_64, 4) == 0
    assert client.cfg_read(ctx, msi + PCI_MSI_PENDING_64, 4) == MSI_PENDING

    flags = client.cfg_read(ctx, msix + PCI_MSIX_FLAGS, 2)
    assert flags & MSIX_FLAGS_RW_MASK == 0
    assert flags & PCI_MSIX_FLAGS_QSIZE == MSIX_FLAGS_RO


@patch("libvfio_user.reset_cb", return_value=0)
@patch('libvfio_user.quiesce_cb')
def test_device_reset_resets_msi_msix(mock_quiesce, mock_reset):
    """
    Tests that a device reset clears the writable MSI and MSI-X fields and
    keeps the read-only ones.
    """
    setup_pci_dev()
    add_msi_msix_caps()

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    msi, msix = enable_msi_msix(client)

    msg(ctx, client.sock, VFIO_USER_DEVICE_RESET)
    mock_reset.assert_called_once_with(ctx, VFU_RESET_DEVICE)

    assert_msi_msix_reset(client, msi, msix)


@patch("libvfio_user.reset_cb", return_value=0)
@patch('libvfio_user.quiesce_cb')
def test_flr_resets_msi_msix(mock_quiesce, mock_reset):
    """
    Tests that a function level reset clears the writable MSI and MSI-X fields
    and keeps the read-only ones.
    """
    setup_pci_dev()
    setup_flrc(ctx)
    add_msi_msix_caps()

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    msi, msix = enable_msi_msix(client)

    # initiate FLR
    px = vfu_pci_find_capability(ctx, False, PCI_CAP_ID_EXP)
    client.cfg_write(ctx, px + PCI_EXP_DEVCTL, PCI_EXP_DEVCTL_BCR_FLR, 2)
    mock_reset.assert_called_once_with(ctx, VFU_RESET_PCI_FLR)

    assert_msi_msix_reset(client, msi, msix)


def test_pci_cap_write_pxdc2():

    setup_pci_dev()
    setup_flrc(ctx)

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    offset = (vfu_pci_find_capability(ctx, False, PCI_CAP_ID_EXP) +
              PCI_EXP_DEVCTL2)
    data = b'\xde\xad'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data)
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=len(data))
    assert payload == data


def test_pci_cap_write_pxlc2():

    setup_pci_dev()
    setup_flrc(ctx)

    ret = vfu_realize_ctx(ctx)
    assert ret == 0
    client = connect_client(ctx)

    offset = (vfu_pci_find_capability(ctx, False, PCI_CAP_ID_EXP) +
              PCI_EXP_LNKCTL2)
    data = b'\xbe\xef'
    write_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX, offset=offset,
                 count=len(data), data=data)
    payload = read_region(ctx, client.sock, VFU_PCI_DEV_CFG_REGION_IDX,
                          offset=offset, count=len(data))
    assert payload == data


# ex: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab: #
