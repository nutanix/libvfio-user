/*
 * Copyright (c) 2020 Nutanix Inc. All rights reserved.
 *
 * Authors: Thanos Makatos <thanos@nutanix.com>
 *          Swapnil Ingle <swapnil.ingle@nutanix.com>
 *          Felipe Franciosi <felipe@nutanix.com>
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *      * Redistributions of source code must retain the above copyright
 *        notice, this list of conditions and the following disclaimer.
 *      * Redistributions in binary form must reproduce the above copyright
 *        notice, this list of conditions and the following disclaimer in the
 *        documentation and/or other materials provided with the distribution.
 *      * Neither the name of Nutanix nor the names of its contributors may be
 *        used to endorse or promote products derived from this software without
 *        specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL <COPYRIGHT HOLDER> BE LIABLE FOR ANY
 *  DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 *  (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 *  SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 *  CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 *  LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 *  OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 *  DAMAGE.
 *
 */

#ifndef LIB_VFIO_USER_IRQ_H
#define LIB_VFIO_USER_IRQ_H

#include "private.h"

const char *
vfio_irq_idx_to_str(int index);

void
irqs_reset(vfu_ctx_t *vfu_ctx);

int
handle_device_get_irq_info(vfu_ctx_t *vfu_ctx, vfu_msg_t *msg);

int
handle_device_set_irqs(vfu_ctx_t *vfu_ctx, vfu_msg_t *msg);

/* Number of pending bits in a QWORD of the MSI-X Pending Bit Array (PBA). */
#define MSIX_PBA_QWORD_BITS (sizeof(uint64_t) * CHAR_BIT)

/*
 * Size in bytes of the PBA of an MSI-X table with nr_vectors entries: one
 * pending bit per vector, rounded up to a QWORD.
 */
#define MSIX_PBA_SIZE(nr_vectors) \
    (ROUND_UP((size_t)(nr_vectors), MSIX_PBA_QWORD_BITS) / CHAR_BIT)

/*
 * Allocate the pending bits of the MSI-X capability managed by the library,
 * whose table has nr_vectors entries. Called when the context is realized.
 */
int
irqs_msix_alloc_pending(vfu_ctx_t *vfu_ctx, uint32_t nr_vectors);

/*
 * Signal the pending MSI-X vectors and clear their pending bits. A vector that
 * can't be signalled stays pending. Called when the MSI-X Function Mask is
 * cleared with MSI-X enabled, and when the client sets up MSI-X eventfds while
 * MSI-X is enabled and the function is unmasked. Only for the MSI-X capability
 * managed by the library: vfu_ctx->pci_cap_msix_off must be >= 0.
 */
void
irqs_msix_fire_pending(vfu_ctx_t *vfu_ctx);

/*
 * Clear the pending bits of the MSI-X vectors without signalling them. Called
 * on reset. Only for the MSI-X capability managed by the library:
 * vfu_ctx->pci_cap_msix_off must be >= 0.
 */
void
irqs_msix_clear_pending(vfu_ctx_t *vfu_ctx);

#endif /* LIB_VFIO_USER_IRQ_H */

/* ex: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab: */
