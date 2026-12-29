static atomic_flag opening=ATOMIC_FLAG_INIT;
static int conflict(int writer)
{
    int busy=0;
    ifs_fs_session_lock_v2(&sessions.guard);
    for(IfsFsSessionLinkV2 *l=sessions.head;l;l=l->next){
        Volume *v=l->volume;
        if(writer||!(v->h->capabilities&IFS_FS_HOST_READ_ONLY)){busy=1;break;}
    }
    ifs_fs_session_unlock_v2(&sessions.guard);
    return busy;
}
static void destroy(Volume *v)
{
    discard(v,v->state);release(v,v->reader);release(v,v->plan);release(v,v->cache);
    v->h->release(v->h->context,v);
}
static int info_impl(Volume *v,IfsFsVolumeInfoV2 *out)
{
    if(!out||out->structure_bytes<sizeof(*out))return IFS_FS_INVALID;
    int rc=drain(v);if(rc)return rc;
    if(v->reader){
        const LdZfsSummary *p=&v->reader->pool;
        out->variant=p->byte_order;out->max_name_bytes=255;
        out->block_bytes=1u<<p->ashift;
        out->total_bytes=p->size_bytes;
        out->free_bytes=0; /* No space allocatable by a read-only import. */
        return 0;
    }
    const State *s=v->state;
    unsigned free=s->end-FIRST;
    for(unsigned i=0;i<FILES;i++)free-=blocks(s->file[i].size);
    out->variant=1;out->block_bytes=B;out->max_name_bytes=NAME_LIMIT;
    out->total_bytes=v->h->volume_bytes;out->free_bytes=(uint64_t)free*B;
    return 0;
}
static int mount_volume(const IfsFsHostRuntimeV2 *h,void **out,IfsFsVolumeInfoV2 *info)
{
    if(!out||!info||info->structure_bytes<sizeof(*info)||!ifs_fs_host_v2_valid(h))
        return IFS_FS_INVALID;
    *out=NULL;
    int profile=h->volume_bytes>=(128u<<20) && h->volume_bytes<=(UINT64_C(4)<<30) &&
                h->logical_sector_bytes<=BLK && !(h->volume_bytes%LABEL);
    if(!profile && !(h->capabilities&IFS_FS_HOST_READ_ONLY))return IFS_FS_UNSUPPORTED;
    if(atomic_flag_test_and_set(&opening))return IFS_FS_BUSY;
    int rc=conflict(!(h->capabilities&IFS_FS_HOST_READ_ONLY))?IFS_FS_BUSY:0;
    Volume *v=NULL;
    if(!rc){
        v=h->allocate(h->context,sizeof(*v));
        if(!v)rc=IFS_FS_NO_MEMORY;
        else{
            memset(v,0,sizeof(*v));ifs_fs_session_copy_host_v2(&v->runtime,h);
            v->h=&v->runtime;
            /* Only decode() initialises the per-file allocations. A pool
             * outside the writable geometry goes straight to the reader. */
            if(profile){
                v->state=reserve(v,sizeof(State));
                if(!v->state)rc=IFS_FS_NO_MEMORY;
            }
        }
    }
    uint8_t root[128];
    if(!rc){
        rc=profile?decode(v,v->state):IFS_FS_UNSUPPORTED;
        if(rc==IFS_FS_UNSUPPORTED && (h->capabilities&IFS_FS_HOST_READ_ONLY)){
            discard(v,v->state);v->state=NULL;
            v->reader=reserve(v,sizeof(*v->reader));
            rc=v->reader?zfs_reader_open(v->reader,v->h):IFS_FS_NO_MEMORY;
        }else if(!rc)rc=verify_state(v,v->state,&v->stale,root);
    }
    if(!rc){v->dirty=!!v->stale;rc=info_impl(v,info);}
    if(!rc)rc=ifs_fs_session_publish_v2(&sessions,&v->session,v,out);
    if(rc&&v)destroy(v);
    atomic_flag_clear(&opening);return rc;
}
static int unmount_volume(void *h)
{
    void *raw=NULL;int rc=ifs_fs_session_lookup_v2(&sessions,h,1,&raw);if(rc)return rc;
    Volume *v=raw;rc=drain(v);destroy(v);return rc;
}
static int format_volume(const IfsFsHostRuntimeV2 *h,uint32_t variant,const char *label,uint32_t flags)
{
    if(atomic_flag_test_and_set(&opening))return IFS_FS_BUSY;
    int rc=conflict(1)?IFS_FS_BUSY:zfs_format_host_v2(h,variant,label,flags);
    atomic_flag_clear(&opening);return rc;
}
#define SESSION_CALL(name,args,call) static int name args{ \
    void *raw; int rc=ifs_fs_session_lookup_v2(&sessions,h,0,&raw); \
    if(rc)return rc; \
    Volume *v=raw;rc=(call);ifs_fs_session_return_v2(&sessions,&v->session);return rc;}
SESSION_CALL(check_volume,(void*h,uint32_t flags,uint64_t*n),check_impl(v,flags,n))
SESSION_CALL(mounted_query,(void*h,IfsFsVolumeInfoV2*info),info_impl(v,info))
