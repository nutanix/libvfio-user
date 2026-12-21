#
# Copyright (c) 2026 Kundan Singh
#
# Authors: Kundan Singh <kundan121@users.noreply.github.com>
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

#
# Tests that vfu_irq_trigger() honours the MSI-X Function Mask: a vector
# triggered while the function is masked is left pending and is signalled when
# the function is unmasked.
#

from unittest.mock import call, patch
from libvfio_user import *
import errno

EFD_NONBLOCK = 0o4000

# largest value an eventfd counter can hold
EVENTFD_MAX = 0xfffffffffffffffe

# The MSI-X table has 8 entries, at offset 0 of BAR0, and the PBA is at offset
# 2048. The device sets up 16 MSI-X interrupts, so vectors 8 to 15 have no
# entry in the MSI-X table.
MSIX_NR_VECTORS = 8
MSIX_NR_IRQS = 16
MSIX_PBA_OFFSET = 2048

ctx = None
client = None
efds = []
msix = None


def setup_function(function):
    global ctx, client, efds, msix

    ctx = vfu_create_ctx(flags=LIBVFIO_USER_FLAG_ATTACH_NB)
    assert ctx is not None

    assert vfu_pci_init(ctx, pci_type=VFU_PCI_TYPE_CONVENTIONAL) == 0
    assert vfu_setup_device_reset_cb(ctx) == 0
    vfu_setup_device_quiesce_cb(ctx)
    ret = vfu_setup_region(ctx, index=VFU_PCI_DEV_BAR0_REGION_IDX, size=4096,
                           flags=VFU_REGION_FLAG_RW | VFU_REGION_FLAG_MEM)
    assert ret == 0
    assert vfu_setup_device_nr_irqs(ctx, VFU_DEV_MSIX_IRQ, MSIX_NR_IRQS) == 0
    pos = vfu_pci_add_capability(ctx, pos=0, flags=0,
                                 data=struct.pack("<ccHII",
                                                  to_byte(PCI_CAP_ID_MSIX),
                                                  b'\0', MSIX_NR_VECTORS - 1,
                                                  0, MSIX_PBA_OFFSET))
    assert pos == PCI_STD_HEADER_SIZEOF
    msix = pos

    assert vfu_realize_ctx(ctx) == 0
    client = connect_client(ctx)

    # an eventfd for each interrupt
    efds = [eventfd(flags=EFD_NONBLOCK) for _ in range(MSIX_NR_IRQS)]
    set_msix_eventfds(efds)


def teardown_function(function):
    vfu_destroy_ctx(ctx)
    for fd in efds:
        os.close(fd)


def set_msix_eventfds(fds):
    """
    Sets up the given eventfds for the MSI-X interrupts, or, without any,
    tears down the MSI-X eventfds, as QEMU does when it disables MSI-X.
    """
    if fds:
        flags = VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_EVENTFD
    else:
        flags = VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_NONE
    payload = vfio_irq_set(argsz=len(vfio_irq_set()), flags=flags,
                           index=VFU_DEV_MSIX_IRQ, start=0, count=len(fds))
    msg(ctx, client.sock, VFIO_USER_DEVICE_SET_IRQS, payload, fds=fds)


def set_msix_flags(flags):
    """Writes the MSI-X Message Control register."""
    client.cfg_write(ctx, msix + PCI_MSIX_FLAGS, flags, 2)


def signalled(vector):
    """Returns how many times the vector was signalled since the last call."""
    try:
        return struct.unpack("Q", os.read(efds[vector], 8))[0]
    except OSError as e:
        assert e.errno == errno.EAGAIN
        return 0


def pba(*vectors):
    """Returns the PBA with the pending bits of the given vectors set."""
    bits = 0
    for vector in vectors:
        bits |= 1 << vector
    # 8 vectors fit in one QWORD
    return struct.pack("<Q", bits)


@patch("libvfio_user.msix_pba")
def test_msix_function_mask(mock_msix_pba):
    """
    Tests that a vector triggered while the MSI-X Function Mask is set is not
    signalled but left pending, and that clearing the Function Mask signals it
    once and clears its pending bit.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # mask the function and trigger vector 3: it is left pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 3) == 0
    assert signalled(3) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(3))

    # the vector is already pending, so the PBA doesn't change
    mock_msix_pba.reset_mock()
    assert vfu_irq_trigger(ctx, 3) == 0
    assert signalled(3) == 0
    mock_msix_pba.assert_not_called()

    # unmask: the pending vector is signalled once and only it
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    mock_msix_pba.assert_called_once_with(ctx, pba())
    for vector in range(MSIX_NR_IRQS):
        assert signalled(vector) == (1 if vector == 3 else 0)

    # the pending bit was cleared: masking and unmasking again signals nothing
    mock_msix_pba.reset_mock()
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(3) == 0
    mock_msix_pba.assert_not_called()

    # once unmasked, a trigger is signalled right away
    assert vfu_irq_trigger(ctx, 3) == 0
    assert signalled(3) == 1
    mock_msix_pba.assert_not_called()


@patch("libvfio_user.msix_pba")
def test_msix_function_mask_several_vectors(mock_msix_pba):
    """
    Tests that the MSI-X PBA callback gets the whole PBA once for each change,
    including when unmasking the function signals several vectors.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # each trigger while the function is masked sets one more pending bit
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 0) == 0
    assert vfu_irq_trigger(ctx, 7) == 0
    assert mock_msix_pba.call_args_list == [call(ctx, pba(0)),
                                            call(ctx, pba(0, 7))]

    # unmask: both vectors are signalled, with a single call of the callback
    mock_msix_pba.reset_mock()
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    mock_msix_pba.assert_called_once_with(ctx, pba())
    assert signalled(0) == 1
    assert signalled(7) == 1


def test_msix_function_mask_no_callback():
    """
    Tests that the Function Mask is honoured without an MSI-X PBA callback.
    """
    # trigger vectors 0 and 7 while the function is masked: neither is
    # signalled
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 0) == 0
    assert vfu_irq_trigger(ctx, 7) == 0
    assert signalled(0) == 0
    assert signalled(7) == 0

    # unmask: both are signalled
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(0) == 1
    assert signalled(7) == 1


def test_msix_vector_not_in_table():
    """
    Tests that triggering a vector that has no entry in the MSI-X table fails
    with EINVAL while MSI-X is enabled, whether or not the function is masked,
    and that the vector is signalled as before while MSI-X is disabled.
    """
    vector = MSIX_NR_VECTORS + 4

    # function masked: there is no pending bit for the vector
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, vector) == -1
    assert c.get_errno() == errno.EINVAL
    assert signalled(vector) == 0

    # function unmasked: there is no MSI-X table entry either
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert vfu_irq_trigger(ctx, vector) == -1
    assert c.get_errno() == errno.EINVAL
    assert signalled(vector) == 0

    # MSI-X disabled: the vectors are used for INTx or MSI, the vector is
    # signalled
    set_msix_flags(0)
    assert vfu_irq_trigger(ctx, vector) == 0
    assert signalled(vector) == 1


@patch("libvfio_user.msix_pba")
def test_msix_function_mask_msix_disabled(mock_msix_pba):
    """
    Tests that the Function Mask has no effect while MSI-X is disabled, as the
    vectors are then used for INTx or MSI.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # Function Mask set but MSI-X disabled: the vector is signalled right away
    set_msix_flags(PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 1) == 0
    assert signalled(1) == 1
    mock_msix_pba.assert_not_called()


@patch("libvfio_user.msix_pba")
def test_msix_disable_keeps_pending(mock_msix_pba):
    """
    Tests that disabling MSI-X while the function is masked doesn't signal the
    pending vectors, and that they are signalled once MSI-X is enabled with the
    function unmasked.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # make vector 5 pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 5) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(5))

    # disable MSI-X: the vector is not signalled and stays pending
    mock_msix_pba.reset_mock()
    set_msix_flags(0)
    assert signalled(5) == 0
    mock_msix_pba.assert_not_called()

    # enable MSI-X with the function unmasked: the vector is signalled
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(5) == 1
    mock_msix_pba.assert_called_once_with(ctx, pba())


@patch("libvfio_user.msix_pba")
def test_msix_unmask_signal_fails(mock_msix_pba):
    """
    Tests that a pending vector that can't be signalled when the function is
    unmasked stays pending, and is signalled the next time the function is
    unmasked.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # make vector 6 pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 6) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(6))

    # fill up the vector's eventfd counter, so that signalling it fails with
    # EAGAIN
    os.write(efds[6], struct.pack("Q", EVENTFD_MAX))

    # unmask: signalling fails, so the vector stays pending and the PBA
    # doesn't change
    mock_msix_pba.reset_mock()
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    mock_msix_pba.assert_not_called()

    # nothing was added to the counter, it still holds what we wrote above;
    # read it, so that the next signal fits
    assert signalled(6) == EVENTFD_MAX

    # mask and unmask again: the vector is signalled and no longer pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(6) == 1
    mock_msix_pba.assert_called_once_with(ctx, pba())


@patch("libvfio_user.reset_cb", return_value=0)
@patch("libvfio_user.msix_pba")
def test_msix_reset_clears_pending(mock_msix_pba, mock_reset):
    """
    Tests that a device reset clears the pending bits without signalling the
    pending vectors.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # make vector 2 pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 2) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(2))

    # reset: the pending bit and the MSI-X flags are cleared, and the vector
    # is not signalled
    mock_msix_pba.reset_mock()
    msg(ctx, client.sock, VFIO_USER_DEVICE_RESET)
    mock_reset.assert_called_once_with(ctx, VFU_RESET_DEVICE)
    mock_msix_pba.assert_called_once_with(ctx, pba())
    assert client.cfg_read(ctx, msix + PCI_MSIX_FLAGS, 2) == \
        MSIX_NR_VECTORS - 1
    assert signalled(2) == 0

    # nothing is left pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(2) == 0


@patch("libvfio_user.msix_pba")
def test_msix_pending_signalled_when_eventfd_set(mock_msix_pba):
    """
    Tests that a pending vector stays pending when MSI-X is enabled with the
    function unmasked but the vector has no eventfd, and is signalled once the
    client sets up its eventfd (see the last paragraph of the documentation of
    vfu_irq_trigger()). QEMU tears down the eventfds when MSI-X is disabled and
    sets them up again only after the config write that enables MSI-X.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0

    # make vector 4 pending, then disable MSI-X and tear down the eventfds
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 4) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(4))
    set_msix_flags(0)
    set_msix_eventfds([])

    # eventfds set up while MSI-X is disabled: the vector stays pending
    mock_msix_pba.reset_mock()
    set_msix_eventfds(efds)
    set_msix_eventfds([])
    assert signalled(4) == 0
    mock_msix_pba.assert_not_called()

    # enable MSI-X with the function unmasked: there is no eventfd to signal,
    # so the vector stays pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    mock_msix_pba.assert_not_called()

    # the eventfds are set up: the vector is signalled and no longer pending
    set_msix_eventfds(efds)
    assert signalled(4) == 1
    mock_msix_pba.assert_called_once_with(ctx, pba())
    for vector in range(MSIX_NR_IRQS):
        assert signalled(vector) == 0


@patch("libvfio_user.msix_pba")
def test_msix_function_mask_no_eventfd(mock_msix_pba):
    """
    Tests vfu_irq_trigger() for a vector that has no eventfd. With MSI-X
    enabled and the function unmasked it fails with ENOENT (case 4 of its
    documentation). With the function masked it returns 0 and the vector
    becomes pending (case 3), to be signalled once the vector has an eventfd
    and the function is unmasked.
    """
    assert vfu_setup_msix_pba_callback(ctx) == 0
    set_msix_eventfds([])

    # function unmasked, no eventfd: the trigger fails as before
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert vfu_irq_trigger(ctx, 2) == -1
    assert c.get_errno() == errno.ENOENT
    mock_msix_pba.assert_not_called()

    # function masked, no eventfd: the vector is left pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE | PCI_MSIX_FLAGS_MASKALL)
    assert vfu_irq_trigger(ctx, 2) == 0
    mock_msix_pba.assert_called_once_with(ctx, pba(2))

    # the eventfds are set up while the function is masked: nothing is
    # signalled yet
    mock_msix_pba.reset_mock()
    set_msix_eventfds(efds)
    assert signalled(2) == 0
    mock_msix_pba.assert_not_called()

    # unmask: the vector is signalled and no longer pending
    set_msix_flags(PCI_MSIX_FLAGS_ENABLE)
    assert signalled(2) == 1
    mock_msix_pba.assert_called_once_with(ctx, pba())

# ex: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab:
