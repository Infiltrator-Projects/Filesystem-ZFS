/* SPDX-License-Identifier: GPL-3.0-or-later
 * Genuine Common V2 bounded-host qualification without a previous ABI.
 */
#include <infiltratr/filesystem_module_v2.h>
#include <stdint.h>
#include "zfs_label_fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "ZFS ABI test failed: %s at %d\n", #x, __LINE__); return 1; } } while (0)
typedef struct {
    uint8_t *image;
    uint64_t length;
    uint32_t sector;
    int fail;
    int fail_config;
} Image;
static int image_read(void *opaque, uint64_t at, void *dst, uint32_t bytes)
{
    Image *image = (Image *)opaque;
    if (image->fail ||
        (image->fail_config && at >= 16384u && at < 131072u) ||
        at % image->sector || bytes % image->sector ||
        bytes > image->sector || at > image->length ||
        bytes > image->length - at) return -1;
    memcpy(dst, image->image + at, bytes);
    return 0;
}
static void *image_allocate(void *p, size_t size)
{ (void)p; return malloc(size); }
static void image_release(void *p, void *value)
{ (void)p; free(value); }
static void put_le64(uint8_t *p, uint64_t value)
{
    unsigned i;
    for (i = 0u; i < 8u; ++i) p[i] = (uint8_t)(value >> (8u * i));
}
/* Minimal XDR nvlist for a recognised pool member. A volume mount would
 * additionally require a supported topology and valid MOS. */
static void append_be32(uint8_t **cursor, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) *(*cursor)++ = (uint8_t)(value >> (24u - i * 8u));
}
static void label_config(uint8_t *block)
{
    uint8_t *p = block + 4;
    block[0] = 1;
    append_be32(&p, 0);
    append_be32(&p, 1);
    const char *keys[] = {"pool_guid", "guid", "top_guid"};
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t length = (uint32_t)strlen(keys[i]);
        uint32_t padded = (length + 3u) & ~3u;
        uint32_t pair = 8u + 4u + padded + 8u + 8u;
        append_be32(&p, pair); append_be32(&p, pair); append_be32(&p, length);
        memcpy(p, keys[i], length); p += padded;
        append_be32(&p, 8u); append_be32(&p, 1u);
        fixture_word(p, i + 1u, 1); p += 8;
    }
    append_be32(&p, 0); append_be32(&p, 0);
    seal_label(block, 112u * 1024u, 16384u, 0);
}

extern const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void);
int main(void)
{
    const IfsFsModuleApiV2 *api = infiltrator_filesystem_api_v2();
    CHECK(ifs_fs_api_v2_valid(api, "zfs"));
    CHECK(api->runtime_profiles == (IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE));
    CHECK(api->group_mask == (IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)|
                        IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)));
    const IfsFsVolumeOpsV2 *vol=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    CHECK(vol && vol->format && vol->header.capabilities==(IFS_FS_VOLUME_FORMAT|IFS_FS_VOLUME_QUERY|IFS_FS_VOLUME_CHECK|IFS_FS_VOLUME_REPAIR|IFS_FS_VOLUME_SYNC));
    const IfsFsCoreOpsV2 *core =
        (const IfsFsCoreOpsV2 *)ifs_fs_group_v2(api, IFS_FS_GROUP_CORE);
    CHECK(core && core->header.capabilities == IFS_FS_CORE_ALL);
    CHECK(core->probe && core->mount && core->write && core->read);

    Image image = {0};
    image.length = 2u * 1024u * 1024u;
    image.sector = 512u;
    image.image = (uint8_t *)calloc(1u, (size_t)image.length);
    CHECK(image.image != NULL);
    IfsFsHostRuntimeV2 host = {0};
    host.abi_version = IFS_FS_HOST_ABI_V2;
    host.structure_bytes = sizeof(host);
    host.capabilities = IFS_FS_HOST_READ_ONLY;
    host.volume_bytes = image.length;
    host.logical_sector_bytes = 512u;
    host.physical_sector_bytes = 512u;
    host.maximum_transfer_bytes = 512u;
    host.context = &image;
    host.read_at = image_read;
    host.allocate = image_allocate;
    host.release = image_release;
    CHECK(ifs_fs_host_v2_valid(&host));

    uint32_t variant = 99u;
    CHECK(core->probe(&host, &variant) == IFS_FS_NOT_FOUND && variant == 0u);
    /* Committed ZFS uberblock in the first leaf vdev label's ring. */
    uint8_t *uberblock = image.image + 128u * 1024u;
    put_le64(uberblock, UINT64_C(0x00bab10c));
    put_le64(uberblock + 8u, 5000u);
    put_le64(uberblock + 16u, 42u);
    CHECK(core->probe(&host, &variant) == IFS_FS_CORRUPT && variant == 0u);
    label_config(image.image + 16384u);
    CHECK(core->probe(&host, &variant) == IFS_FS_CORRUPT);
    seal_label(uberblock, 1024u, 128u * 1024u, 0);
    CHECK(core->probe(&host, &variant) == IFS_FS_CORRUPT);
    put_le64(uberblock + 40u, 8u);
    put_le64(uberblock + 88u, UINT64_C(11) << 48u);
    put_le64(uberblock + 120u, 42u);
    seal_label(uberblock, 1024u, 128u * 1024u, 0);
    CHECK(core->probe(&host, &variant) == IFS_FS_OK);
    uberblock[31] ^= 1;
    CHECK(core->probe(&host, &variant) == IFS_FS_CORRUPT);
    uberblock[31] ^= 1;
    image.image[16384u + 5000u] ^= 1;
    CHECK(core->probe(&host, &variant) == IFS_FS_CORRUPT);
    image.image[16384u + 5000u] ^= 1;
    CHECK(core->probe(&host, &variant) == IFS_FS_OK && variant == 1u);

    /* A 4Kn host must never receive a sub-sector read from the module. */
    host.logical_sector_bytes = 4096u;
    host.physical_sector_bytes = 4096u;
    host.maximum_transfer_bytes = 4096u;
    image.sector = 4096u;
    CHECK(ifs_fs_host_v2_valid(&host));
    CHECK(core->probe(&host, &variant) == IFS_FS_OK && variant == 1u);
    /* The first vdev config is read only after finding an uberblock.
     * Its I/O failure must propagate, not be hidden as an empty nvlist. */
    image.fail_config = 1;
    variant = 77u;
    CHECK(core->probe(&host, &variant) == IFS_FS_IO_ERROR && variant == 0u);
    image.fail_config = 0;
    CHECK(core->probe(&host, &variant) == IFS_FS_OK && variant == 1u);
    image.fail = 1;
    CHECK(core->probe(&host, &variant) == IFS_FS_IO_ERROR);
    image.fail = 0;
    host.read_at = NULL;
    CHECK(core->probe(&host, &variant) == IFS_FS_INVALID);
    free(image.image);
    puts("ZFS-COMMON-V2-HOSTED-PROBE-PASS");
    return 0;
}
