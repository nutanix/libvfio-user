/*
 * Copyright (c) 2020 Nutanix Inc. All rights reserved.
 *
 * Authors: Thanos Makatos <thanos@nutanix.com>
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

#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <setjmp.h>
#include <cmocka.h>
#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <assert.h>
#include <alloca.h>
#include <string.h>
#include <linux/pci_regs.h>
#include <sys/param.h>

#include "dma.h"
#include "fd_cache.h"
#include "irq.h"
#include "libvfio-user.h"
#include "migration.h"
#include "migration_priv.h"
#include "mocks.h"
#include "pci.h"
#include "private.h"
#include "tran_sock.h"

/*
 * These globals are used in the unit tests; they're re-initialized each time by
 * setup(), but having them as globals makes for significantly less
 * boiler-plate.
 */
static dma_controller_t dma;
static vfu_ctx_t vfu_ctx;
static vfu_msg_t msg;
static size_t nr_fds;
static int fds[2];
static int ret;

static vfu_msg_t *
mkmsg(enum vfio_user_command cmd, void *data, size_t size)
{
    msg.hdr.cmd = cmd;
    msg.hdr.msg_size = size;
    msg.in.iov.iov_base = data;
    msg.in.iov.iov_len = size;

    if (nr_fds != 0) {
        msg.in.fds = fds;
        msg.in.nr_fds = nr_fds;
    } else {
        msg.in.fds = NULL;
        msg.in.nr_fds = 0;
    }

    return &msg;
}

/*
 * FIXME we shouldn't have to specify a setup function explicitly for each unit
 * test, cmocka should provide that. E.g. cmocka_run_group_tests enables us to
 * run a function before/after ALL unit tests have finished, we can extend it
 * and provide a function to execute before and after each unit test.
 */
static int
setup(void **state UNUSED)
{
    memset(&vfu_ctx, 0, sizeof(vfu_ctx));

    vfu_ctx.client_max_fds = 10;

    vfu_ctx.dma = &dma;
    vfu_ctx.dma->max_regions = 10;
    vfu_ctx.dma->max_size = 1024 * 1024;
    vfu_ctx.dma->vfu_ctx = &vfu_ctx;
    btree_init(&vfu_ctx.dma->regions);

    memset(&msg, 0, sizeof(msg));

    msg.hdr.flags |= VFIO_USER_F_TYPE_COMMAND;
    msg.hdr.msg_size = sizeof(msg.hdr);

    fds[0] = fds[1] = -1;
    nr_fds = 0;
    ret = 0;

    unpatch_all();
    return 0;
}

static int
teardown(void **state UNUSED)
{
    dma_memory_region_t *region;
    btree_iter_t iter;

    btree_iter_init(&vfu_ctx.dma->regions, 0, &iter);
    while ((region = btree_iter_remove(&iter)) != NULL) {
        fd_cache_put(&region->fd);
        free(region);
    }
    return 0;
}

/* FIXME must replace test_dma_map_without_dma */

static void
test_dma_map_mappable_without_fd(void **state UNUSED)
{
    struct vfio_user_dma_map dma_map = {
        .argsz = sizeof(dma_map),
    };

    ret = handle_dma_map(&vfu_ctx,
                         mkmsg(VFIO_USER_DMA_MAP, &dma_map, sizeof(dma_map)),
                         &dma_map);
    assert_int_equal(0, ret);
}

static int check_fd_ptr(const CMockaValueData value,
                        const CMockaValueData fd_val)
{
    int *fd_ptr = (int *)(uintptr_t)extract_uint_from_cmocka_value(value);
    int expected_fd = (int)extract_int_from_cmocka_value(fd_val);
    return fd_ptr != NULL && *fd_ptr == expected_fd;
}

static void
test_dma_map_without_fd(void **state UNUSED)
{
    struct vfio_user_dma_map dma_map = {
        .argsz = sizeof(dma_map),
        .addr = 0xdeadbeef,
        .size = 0xcafebabe,
        .offset = 0x8badf00d,
        .flags = 0
    };

    patch("dma_controller_add_region");
    will_return(dma_controller_add_region, 0xfa4e);
    will_return(dma_controller_add_region, 0xfa4e);
    expect_uint_value(dma_controller_add_region, dma, (uintptr_t)vfu_ctx.dma);
    expect_uint_value(dma_controller_add_region, dma_addr, (uintptr_t)dma_map.addr);
    expect_uint_value(dma_controller_add_region, size, dma_map.size);
    expect_check_data(dma_controller_add_region, fd, check_fd_ptr,
                      cast_int_to_cmocka_value(-1));
    expect_int_value(dma_controller_add_region, offset, dma_map.offset);
    expect_uint_value(dma_controller_add_region, prot, PROT_NONE);
    expect_uint_value(dma_controller_add_region, access_mode,
                      REGION_ACCESS_MODE_MSG);
    ret = handle_dma_map(&vfu_ctx,
                         mkmsg(VFIO_USER_DMA_MAP, &dma_map, sizeof(dma_map)),
                         &dma_map);
    assert_int_equal(0, ret);
}

static int
check_dma_info(const CMockaValueData value,
               const CMockaValueData cvalue)
{
    vfu_dma_info_t *info = 
        (vfu_dma_info_t *)(long)extract_uint_from_cmocka_value(value);
    vfu_dma_info_t *cinfo = 
        (vfu_dma_info_t *)(long)extract_uint_from_cmocka_value(cvalue);

    return info->iova.iov_base == cinfo->iova.iov_base &&
        info->iova.iov_len == cinfo->iova.iov_len &&
        info->vaddr == cinfo->vaddr &&
        info->mapping.iov_base == cinfo->mapping.iov_base &&
        info->mapping.iov_len == cinfo->mapping.iov_len &&
        info->page_size == cinfo->page_size &&
        info->prot == cinfo->prot;
}

static int
check_dma_region(const CMockaValueData value,
                 const CMockaValueData cvalue)
{
    dma_memory_region_t *region = 
        (dma_memory_region_t *)(long)extract_uint_from_cmocka_value(value);
    dma_memory_region_t *cregion = 
        (dma_memory_region_t *)(long)extract_uint_from_cmocka_value(cvalue);

    return check_dma_info(cast_ptr_to_cmocka_value(&region->info), 
        cast_ptr_to_cmocka_value(&cregion->info)) &&
        region->fd == cregion->fd &&
        region->offset == cregion->offset;
}

static dma_memory_region_t *
stage_dma_region(dma_controller_t *dma, dma_memory_region_t *region)
{
    uintptr_t key = (uintptr_t)iov_end(&region->info.iova) - 1;
    btree_iter_t iter;

    dma_memory_region_t *value = calloc(1, sizeof(*value));
    assert_non_null(value);
    *value = *region;
    btree_iter_init(&dma->regions, key, &iter);
    assert_int_equal(0, btree_iter_insert(&iter, key, value));
    return value;
}

static void
verify_dma_region(dma_controller_t *dma, dma_memory_region_t *region)
{
    dma_memory_region_t *entry;
    btree_iter_t iter;

    btree_iter_init(&dma->regions, (uintptr_t)region->info.iova.iov_base,
                    &iter);
    entry = btree_iter_get(&iter, NULL);
    assert_non_null(entry);

    assert_int_equal(
        1, check_dma_info(cast_ptr_to_cmocka_value(&entry->info), 
                          cast_ptr_to_cmocka_value(&region->info)));
}

/*
 * Checks that handle_dma_map returns 0 when dma_controller_add_region
 * succeeds.
 */
static void
test_dma_map_return_value(void **state UNUSED)
{
    dma_controller_t dma = { 0 };
    vfu_ctx_t vfu_ctx = { .dma = &dma };
    dma.vfu_ctx = &vfu_ctx;
    struct vfio_user_dma_map dma_map = {
        .argsz = sizeof(dma_map)
    };

    patch("dma_controller_add_region");
    expect_uint_value(dma_controller_add_region, dma, (uintptr_t)vfu_ctx.dma);
    expect_uint_value(dma_controller_add_region, dma_addr, (uintptr_t) dma_map.addr);
    expect_uint_value(dma_controller_add_region, size, dma_map.size);
    expect_check_data(dma_controller_add_region, fd, check_fd_ptr,
                      cast_int_to_cmocka_value(-1));
    expect_int_value(dma_controller_add_region, offset, dma_map.offset);
    expect_uint_value(dma_controller_add_region, prot, PROT_NONE);
    expect_uint_value(dma_controller_add_region, access_mode,
                      REGION_ACCESS_MODE_MSG);
    will_return(dma_controller_add_region, 0);
    will_return(dma_controller_add_region, 2);

    assert_int_equal(0, handle_dma_map(&vfu_ctx,
                                       mkmsg(VFIO_USER_DMA_MAP, &dma_map,
                                             sizeof(dma_map)),
                                       &dma_map));
}

/*
 * Tests that handle_dma_unmap correctly removes a region.
 */
static void
test_handle_dma_unmap(void **state UNUSED)
{
    struct vfio_user_dma_unmap dma_unmap = {
        .argsz = sizeof(dma_unmap),
        .addr = 0x1000,
        .size = 0x1000
    };

    dma_memory_region_t regions[] = {
        {
            .info.iova.iov_base = (void *)0x1000,
            .info.iova.iov_len = 0x1000,
            .fd = -1,
        },
        {
            .info.iova.iov_base = (void *)0x4000,
            .info.iova.iov_len = 0x2000,
            .fd = -1,
        },
        {
            .info.iova.iov_base = (void *)0x8000,
            .info.iova.iov_len = 0x3000,
            .fd = -1,
        },
    };
    stage_dma_region(vfu_ctx.dma, &regions[0]);
    stage_dma_region(vfu_ctx.dma, &regions[1]);
    stage_dma_region(vfu_ctx.dma, &regions[2]);

    vfu_ctx.dma_unregister = mock_dma_unregister;

    expect_uint_value(mock_dma_unregister, vfu_ctx, (uintptr_t)&vfu_ctx);
    expect_check_data(mock_dma_unregister, info, check_dma_info, 
                      cast_ptr_to_cmocka_value(&regions[0].info));

    ret = handle_dma_unmap(&vfu_ctx,
                           mkmsg(VFIO_USER_DMA_UNMAP, &dma_unmap,
                                 sizeof(dma_unmap)),
                           &dma_unmap);

    assert_int_equal(0, ret);
    assert_int_equal(2, btree_size(&vfu_ctx.dma->regions));
    verify_dma_region(vfu_ctx.dma, &regions[1]);
    verify_dma_region(vfu_ctx.dma, &regions[2]);
    free(msg.out.iov.iov_base);
}

static void
test_dma_controller_add_region_no_fd(void **state UNUSED)
{
    vfu_dma_addr_t dma_addr = (void *)0xdeadbeef;
    dma_memory_region_t *r;
    off_t offset = 0;
    size_t size = 0;
    int fd = -1;

    r = dma_controller_add_region(vfu_ctx.dma, dma_addr, size, &fd, offset,
                                  PROT_NONE, REGION_ACCESS_MODE_MSG);
    assert_non_null(r);
    assert_int_equal(1, btree_size(&vfu_ctx.dma->regions));
    assert_ptr_equal(NULL, r->info.vaddr);
    assert_ptr_equal(NULL, r->info.mapping.iov_base);
    assert_int_equal(0, r->info.mapping.iov_len);
    assert_ptr_equal(dma_addr, r->info.iova.iov_base);
    assert_int_equal(size, r->info.iova.iov_len);
    assert_int_equal(sysconf(_SC_PAGE_SIZE), r->info.page_size);
    assert_int_equal(offset, r->offset);
    assert_int_equal(fd, r->fd);
    assert_int_equal(PROT_NONE, r->info.prot);
}

static void
test_dma_controller_add_region_fd_deduplication(void **state UNUSED)
{
    char template[] = "libvfio_user_unit_tests_dma_mapping_XXXXXX";
    vfu_dma_addr_t dma_addr = (void *)0x1000;
    dma_memory_region_t *r1;
    dma_memory_region_t *r2;
    off_t offset = 0;
    size_t size = 0x1000;
    int fd1 = -1;
    int fd2 = -1;

    fd1 = mkstemp(template);
    assert_int_not_equal(-1, fd1);
    assert_int_equal(0, unlink(template));
    assert_int_equal(0, ftruncate(fd1, size * 2));
    fd2 = dup(fd1);
    assert_int_not_equal(-1, fd2);

    r1 = dma_controller_add_region(vfu_ctx.dma, dma_addr, size, &fd1, offset,
                                   PROT_NONE, REGION_ACCESS_MODE_MMAP);
    assert_non_null(r1);
    assert_int_equal(1, btree_size(&vfu_ctx.dma->regions));
    assert_ptr_not_equal(NULL, r1->info.vaddr);
    assert_ptr_not_equal(NULL, r1->info.mapping.iov_base);
    assert_int_equal(size, r1->info.mapping.iov_len);
    assert_ptr_equal(dma_addr, r1->info.iova.iov_base);
    assert_int_equal(size, r1->info.iova.iov_len);
    assert_int_equal(sysconf(_SC_PAGE_SIZE), r1->info.page_size);
    assert_int_not_equal(-1, r1->fd);
    assert_int_equal(PROT_NONE, r1->info.prot);

    /*
     * Add another mapping for the same file and verify that the file
     * descriptor gets de-duplicated.
     */
    r2 = dma_controller_add_region(vfu_ctx.dma, dma_addr + size, size, &fd2,
                                   offset + size, PROT_NONE,
                                   REGION_ACCESS_MODE_MMAP);
    assert_non_null(r2);
    assert_int_equal(2, btree_size(&vfu_ctx.dma->regions));
    assert_int_equal(r1->fd, r2->fd);
}

static void
test_dma_controller_add_region_twice(void **state UNUSED)
{
    char template[] = "libvfio_user_unit_tests_dma_mapping_XXXXXX";
    vfu_dma_addr_t dma_addr = (void *)0x1000;
    dma_memory_region_t *r1, *r2;
    off_t offset = 0;
    size_t size = 0x1000;
    int fd1 = -1;
    int fd2 = -1;

    fd1 = mkstemp(template);
    assert_int_not_equal(-1, fd1);
    assert_int_equal(0, unlink(template));
    assert_int_equal(0, ftruncate(fd1, size));
    fd2 = dup(fd1);
    assert_int_not_equal(-1, fd2);

    r1 = dma_controller_add_region(vfu_ctx.dma, dma_addr, size, &fd1, offset,
                                   PROT_NONE, REGION_ACCESS_MODE_MMAP);
    assert_non_null(r1);
    assert_int_equal(1, btree_size(&vfu_ctx.dma->regions));

    /* Once more to confirm that identical regions are accepted. */
    r2 = dma_controller_add_region(vfu_ctx.dma, dma_addr, size, &fd2, offset,
                                   PROT_NONE, REGION_ACCESS_MODE_MMAP);
    assert_non_null(r2);
    assert_int_equal(1, btree_size(&vfu_ctx.dma->regions));
    assert_ptr_equal(r1, r2);
}

static void
test_dma_controller_remove_region_mapped(void **state UNUSED)
{
    dma_memory_region_t region = {
        .info.iova.iov_base = (void *)0xdeadbeef,
        .info.iova.iov_len = 0x100,
        .info.mapping.iov_base = (void *)0xcafebabe,
        .info.mapping.iov_len = 0x1000,
        .info.vaddr = (void *)0xcafebabe,
        .access_mode = REGION_ACCESS_MODE_MMAP,
        /* Cheating a bit with the fd to avoid opening a file */
        .fd = -1,
    };
    stage_dma_region(vfu_ctx.dma, &region);

    expect_uint_value(mock_dma_unregister, vfu_ctx, (uintptr_t)&vfu_ctx);
    expect_check_data(mock_dma_unregister, info, check_dma_info,
                      cast_ptr_to_cmocka_value(&region));
    /* FIXME add unit test when dma_unregister fails */
    patch("dma_controller_unmap_region");
    expect_uint_value(dma_controller_unmap_region, dma, (uintptr_t)vfu_ctx.dma);
    expect_check_data(dma_controller_unmap_region, region, check_dma_region,
                      cast_ptr_to_cmocka_value(&region));
    assert_int_equal(0,
        dma_controller_remove_region(vfu_ctx.dma, (void *)0xdeadbeef, 0x100,
            mock_dma_unregister, &vfu_ctx));
}

static void
test_dma_controller_remove_region_unmapped(void **state UNUSED)
{
    dma_memory_region_t region = {
        .info.iova.iov_base = (void *)0xdeadbeef,
        .info.iova.iov_len = 0x100,
        .fd = -1,
    };
    stage_dma_region(vfu_ctx.dma, &region);

    expect_uint_value(mock_dma_unregister, vfu_ctx, (uintptr_t)&vfu_ctx);
    expect_check_data(mock_dma_unregister, info, check_dma_info, 
                      cast_ptr_to_cmocka_value(&region.info));
    patch("dma_controller_unmap_region");
    assert_int_equal(0,
        dma_controller_remove_region(vfu_ctx.dma, (void *)0xdeadbeef, 0x100,
            mock_dma_unregister, &vfu_ctx));
}

static void
test_dma_addr_to_sgl(void **state UNUSED)
{
    dma_memory_region_t *r, *r1;
    struct iovec iov[2] = { };
    dma_sg_t sg[2];
    int ret;

    dma_memory_region_t regions[] = {
        {
            .info.iova.iov_base = (void *)0x1000,
            .info.iova.iov_len = 0x4000,
            .info.vaddr = (void *)0xdeadbeef,
            .access_mode = REGION_ACCESS_MODE_MMAP,
        },
        {
            .info.iova.iov_base = (void *)0x5000,
            .info.iova.iov_len = 0x2000,
            .info.vaddr = (void *)0xcafebabe,
            .info.prot = PROT_WRITE,
            .access_mode = REGION_ACCESS_MODE_MMAP,
        },
    };

    r = stage_dma_region(vfu_ctx.dma, &regions[0]);

    /* fast path, region hint hit */
    r->info.prot = PROT_WRITE;
    ret = dma_addr_to_sgl(vfu_ctx.dma, (vfu_dma_addr_t)0x2000,
                          0x400, sg, 1, PROT_READ);
    assert_int_equal(1, ret);
    assert_int_equal(r->info.iova.iov_base, sg[0].dma_addr);
    assert_ptr_equal(r, sg[0].region);
    assert_int_equal(0x2000 - (long)r->info.iova.iov_base,
                     sg[0].offset);
    assert_int_equal(0x400, sg[0].length);
    assert_true(vfu_sg_is_mappable(&vfu_ctx, &sg[0]));

    errno = 0;
    r->info.prot = PROT_WRITE;
    ret = dma_addr_to_sgl(vfu_ctx.dma, (vfu_dma_addr_t)0x6000,
                          0x400, sg, 1, PROT_READ);
    assert_int_equal(-1, ret);
    assert_int_equal(ENOENT, errno);

    r->info.prot = PROT_READ;
    ret = dma_addr_to_sgl(vfu_ctx.dma, (vfu_dma_addr_t)0x2000,
                          0x400, sg, 1, PROT_WRITE);
    assert_int_equal(-1, ret);
    assert_int_equal(EACCES, errno);

    r->info.prot = PROT_READ|PROT_WRITE;
    ret = dma_addr_to_sgl(vfu_ctx.dma, (vfu_dma_addr_t)0x2000,
                          0x400, sg, 1, PROT_READ);
    assert_int_equal(1, ret);

    r1 = stage_dma_region(vfu_ctx.dma, &regions[1]);

    ret = dma_addr_to_sgl(vfu_ctx.dma, (vfu_dma_addr_t)0x1000,
                          0x5000, sg, 2, PROT_READ);
    assert_int_equal(2, ret);
    assert_int_equal(0x4000, sg[0].length);
    assert_int_equal(r->info.iova.iov_base, sg[0].dma_addr);
    assert_ptr_equal(r, sg[0].region);
    assert_int_equal(0, sg[0].offset);
    assert_true(vfu_sg_is_mappable(&vfu_ctx, &sg[0]));

    assert_int_equal(0x1000, sg[1].length);
    assert_int_equal(r1->info.iova.iov_base, sg[1].dma_addr);
    assert_ptr_equal(r1, sg[1].region);
    assert_int_equal(0, sg[1].offset);
    assert_true(vfu_sg_is_mappable(&vfu_ctx, &sg[1]));

    assert_int_equal(0, dma_sgl_get(vfu_ctx.dma, sg, iov, 2));
    assert_int_equal(r->info.vaddr + sg[0].offset, iov[0].iov_base);
    assert_int_equal(sg[0].length, iov[0].iov_len);
    assert_int_equal(r1->info.vaddr + sg[1].offset, iov[1].iov_base);
    assert_int_equal(sg[1].length, iov[1].iov_len);

    /* TODO test more scenarios */
}

static void
test_dma_controller_add_region_unaligned_offset(void **state UNUSED)
{
    char template[] = "libvfio_user_unit_tests_dma_mapping_XXXXXX";
    vfu_dma_addr_t dma_addr = (void *)0x1000;
    long page_size = sysconf(_SC_PAGE_SIZE);
    dma_memory_region_t *r;
    int fd = -1;

    assert(page_size > 0); /* keep coverity happy */
    assert_true(page_size > 0);

    fd = mkstemp(template);
    assert_int_not_equal(-1, fd);
    assert_int_equal(0, unlink(template));
    assert_int_equal(0, ftruncate(fd, page_size * 3));

    r = dma_controller_add_region(vfu_ctx.dma, dma_addr, page_size, &fd, 1,
                                  PROT_READ, REGION_ACCESS_MODE_MMAP);
    assert_non_null(r);
    assert_ptr_equal(r->info.mapping.iov_base + 1, r->info.vaddr);
    /* The whole region, starting at its unaligned offset, must lie
     * within the mapping. */
    assert_true((uintptr_t)r->info.vaddr + page_size <=
                (uintptr_t)r->info.mapping.iov_base +
                r->info.mapping.iov_len);
}

static void
test_vfu_setup_device_dma(void **state UNUSED)
{
    vfu_ctx_t vfu_ctx = { 0 };

    assert_int_equal(0, vfu_setup_device_dma(&vfu_ctx,
                                             LIBVFIO_USER_MAX_DMA_REGIONS, NULL,
                                             NULL));
    assert_non_null(vfu_ctx.dma);
    free(vfu_ctx.dma);
}

typedef struct {
    int fd;
    int conn_fd;
} tran_sock_t;

static void
test_device_is_stopped_and_copying(UNUSED void **state)
{
    assert_false(device_is_stopped_and_copying(vfu_ctx.migration));
    assert_false(device_is_stopped(vfu_ctx.migration));

    size_t i;
    struct migration migration;
    vfu_ctx.migration = &migration;
    for (i = 0; i < VFIO_USER_DEVICE_NUM_STATES; i++) {
        migration.state = i;
        bool r = device_is_stopped_and_copying(vfu_ctx.migration);
        if (i == VFIO_USER_DEVICE_STATE_STOP_COPY) {
            assert_true(r);
        } else {
            assert_false(r);
        }
        r = device_is_stopped(vfu_ctx.migration);
        if (i == VFIO_USER_DEVICE_STATE_STOP) {
            assert_true(r);
        } else {
            assert_false(r);
        }
    }
    vfu_ctx.migration = NULL;
}

static void
test_cmd_allowed_when_stopped_and_copying(UNUSED void **state)
{
    size_t i;

    for (i = 0; i < VFIO_USER_MAX; i++) {
        bool r = cmd_allowed_when_stopped_and_copying(i);
        if (i == VFIO_USER_REGION_READ ||
            i == VFIO_USER_REGION_WRITE ||
            i == VFIO_USER_DEVICE_FEATURE ||
            i == VFIO_USER_MIG_DATA_READ) {
            assert_true(r);
        } else {
            assert_false(r);
        }
    }
}

static void
test_should_exec_command(UNUSED void **state)
{
    struct migration migration = { 0 };

    vfu_ctx.migration = &migration;

    patch("device_is_stopped_and_copying");
    patch("cmd_allowed_when_stopped_and_copying");
    patch("device_is_stopped");

    /* TEST stopped and copying, command allowed */
    will_return(device_is_stopped_and_copying, true);
    expect_uint_value(device_is_stopped_and_copying, 
                      migration, 
                      (uintptr_t)&migration);
    will_return(cmd_allowed_when_stopped_and_copying, true);
    expect_uint_value(cmd_allowed_when_stopped_and_copying, cmd, 0xbeef);
    assert_true(should_exec_command(&vfu_ctx, 0xbeef));

    /* TEST stopped and copying, command not allowed */
    will_return(device_is_stopped_and_copying, true);
    expect_any(device_is_stopped_and_copying, migration);
    will_return(cmd_allowed_when_stopped_and_copying, false);
    expect_any(cmd_allowed_when_stopped_and_copying, cmd);
    assert_false(should_exec_command(&vfu_ctx, 0xbeef));

    /* TEST stopped */
    will_return(device_is_stopped_and_copying, false);
    expect_any(device_is_stopped_and_copying, migration);
    will_return(device_is_stopped, true);
    expect_uint_value(device_is_stopped, migration, (uintptr_t)&migration);
    will_return(cmd_allowed_when_stopped_and_copying, false);
    expect_uint_value(cmd_allowed_when_stopped_and_copying, cmd, 0xbeef);
    assert_false(should_exec_command(&vfu_ctx, 0xbeef));

    /* TEST none of the above */
    will_return(device_is_stopped_and_copying, false);
    expect_any(device_is_stopped_and_copying, migration);
    will_return(device_is_stopped, false);
    expect_any(device_is_stopped, migration);
    assert_true(should_exec_command(&vfu_ctx, 0xbeef));
}

int
main(void)
{
    const struct CMUnitTest tests[] = {
#define CM_TEST_ENTRY(t) cmocka_unit_test_setup_teardown(t, setup, teardown)
        CM_TEST_ENTRY(test_dma_map_mappable_without_fd),
        CM_TEST_ENTRY(test_dma_map_without_fd),
        CM_TEST_ENTRY(test_dma_map_return_value),
        CM_TEST_ENTRY(test_handle_dma_unmap),
        CM_TEST_ENTRY(test_dma_controller_add_region_no_fd),
        CM_TEST_ENTRY(test_dma_controller_add_region_fd_deduplication),
        CM_TEST_ENTRY(test_dma_controller_add_region_twice),
        CM_TEST_ENTRY(test_dma_controller_remove_region_mapped),
        CM_TEST_ENTRY(test_dma_controller_remove_region_unmapped),
        CM_TEST_ENTRY(test_dma_addr_to_sgl),
        CM_TEST_ENTRY(test_dma_controller_add_region_unaligned_offset),
        CM_TEST_ENTRY(test_vfu_setup_device_dma),
        CM_TEST_ENTRY(test_device_is_stopped_and_copying),
        CM_TEST_ENTRY(test_cmd_allowed_when_stopped_and_copying),
        CM_TEST_ENTRY(test_should_exec_command),
#undef CM_TEST_ENTRY
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}

/* ex: set tabstop=4 shiftwidth=4 softtabstop=4 expandtab: */
