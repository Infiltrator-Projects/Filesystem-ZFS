/* SPDX-License-Identifier: GPL-3.0-or-later
 * ZFS.so exports the Common V2 filesystem ABI exclusively. Its source-owned
 * native transaction path and the label probe share one freestanding engine.
 */
#include <infiltratr/filesystem_partition_provider_v2.h>
#include <infiltratr/filesystem_module_v2.h>
#include "zfs_native.h"

#ifndef IFS_ZFS_FIRMWARE
/* Describe the canonical hosted format. Formatting still checks
 * the actual host layout, sector size, alignment and write lease. */
static int default_format_profile(IfsFsFormatProfileV2 *p)
{
    if(!p || p->structure_bytes<sizeof(*p))return IFS_FS_INVALID;
    *p=(IfsFsFormatProfileV2){
        .structure_bytes=sizeof(*p),.flags=IFS_FS_FORMAT_ACCEPTS_LABEL|IFS_FS_FORMAT_REQUIRE_CHECK,
        .format_variant=1u,.probe_variant=1u,
        .exact_block_bytes=65536u,.layout=IFS_FS_LAYOUT_MULTI_EXTENT,
        .minimum_bytes=UINT64_C(131072)*1024u,
        .recommended_bytes=UINT64_C(256)*1024u*1024u,
        .maximum_bytes=UINT64_C(4096)*1024u*1024u
    };
    return IFS_FS_OK;
}
static const IfsFsFormatProfileOpsV2 format_profile_group={
    .header={IFS_FS_GROUP_ABI_V2,sizeof(IfsFsFormatProfileOpsV2),
             IFS_FS_GROUP_FORMAT_PROFILE,0u,IFS_FS_FORMAT_PROFILE_DEFAULT},
    .get_default=default_format_profile
};

#endif
static const IfsFsGroupHeaderV2 *zfs_query_v2(
    uint32_t id, uint32_t minimum, uint32_t maximum)
{
    if(minimum>IFS_FS_GROUP_ABI_V2 || maximum<IFS_FS_GROUP_ABI_V2)return NULL;
    if(id==IFS_FS_GROUP_ALLOCATION)return &allocation_ops.header;
    if(id==IFS_FS_GROUP_DEFRAG)return &defrag_ops.header;
    if(id==IFS_FS_GROUP_CORE)return &zfs_core_v2.header;
#ifndef IFS_ZFS_FIRMWARE
    if (id == IFS_FS_GROUP_FORMAT_PROFILE) return &format_profile_group.header;
    if(id==IFS_FS_GROUP_VOLUME)return &zfs_volume_v2.header;
#endif
    return NULL;
}
static const IfsPartitionModuleV2 zfs_api_v2 = {
    {
    .abi_version = IFS_FS_COMMON_ABI_V2,
    .structure_bytes = sizeof(IfsPartitionModuleV2),
    .format_id = "zfs",
#ifdef IFS_ZFS_FIRMWARE
    .runtime_profiles = IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE,
#else
    .runtime_profiles = (IFS_FS_PROFILE_HOSTED | IFS_FS_PROFILE_FREESTANDING | IFS_FS_PROFILE_FIRMWARE),
#endif
    .group_mask = IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)
#ifndef IFS_ZFS_FIRMWARE
        | IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)
        | IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)
#endif
    ,
    .query_group = zfs_query_v2
},
    IFS_PARTITION_PROVIDER_V2
};
__attribute__((visibility("default")))
const IfsFsModuleApiV2 *infiltrator_filesystem_api_v2(void)
{
    return &zfs_api_v2.base;
}
