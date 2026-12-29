/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <infiltratr/filesystem_session_v2.h>
typedef struct {
    IfsFsSessionLinkV2 session;
    IfsFsHostRuntimeV2 runtime;
    const IfsFsHostRuntimeV2 *h;
    State *state;
    ZfsReader *reader;
    void *plan;
    unsigned dirty,stale,buffered,file_id;
    uint8_t *cache;
} Volume;
static IfsFsSessionRegistryV2 sessions=IFS_FS_SESSION_REGISTRY_INIT_V2;
static int drain(Volume *v);
static void *reserve(const Volume *v,size_t n){return v->h->allocate(v->h->context,n);}
static void release(const Volume *v,void *p){if(p)v->h->release(v->h->context,p);}
/* Checksum and extent storage belongs to the volume's host. Each
 * data record can contribute at most one extent to its file. */
static int resize_records(const Volume *v,File *f,unsigned capacity)
{
    if(capacity<=f->capacity)return 0;
    Tag *tags=reserve(v,(size_t)capacity*sizeof(*tags));
    Run *runs=reserve(v,(size_t)capacity*sizeof(*runs));
    if(!tags||!runs){release(v,tags);release(v,runs);return IFS_FS_NO_MEMORY;}
    if(f->capacity)memcpy(tags,f->tag,(size_t)f->capacity*sizeof(*tags));
    if(f->count)memcpy(runs,f->run,(size_t)f->count*sizeof(*runs));
    release(v,f->tag);release(v,f->run);
    f->tag=tags;f->run=runs;f->capacity=capacity;
    return 0;
}
static void release_files(const Volume *v,State *s)
{
    for(unsigned i=0;i<FILES;i++){
        release(v,s->file[i].tag);release(v,s->file[i].run);
    }
}
static void discard(const Volume *v,State *s)
{
    if(s){release_files(v,s);release(v,s);}
}
static uint64_t now(const Volume *v)
{return v->h->realtime_ns?v->h->realtime_ns(v->h->context)/1000000000u:0;}
static int barrier(const Volume *v){return v->h->flush(v->h->context)?IFS_FS_IO_ERROR:0;}
static int rd(const Volume *v,uint64_t off,uint8_t *p,unsigned n)
{return ifs_fs_host_read_bytes_v2(v->h,off,p,n);}
static int page_io(const Volume *v,uint64_t off,const uint8_t *p,unsigned n,int verify)
{
    int rc=verify?0:write_at(v->h,off,p,n);if(rc)return rc;
    uint8_t *b=reserve(v,B);if(!b)return IFS_FS_NO_MEMORY;
    while(n&&!rc){
        unsigned part=n>B?B:n;
        rc=rd(v,off,b,part);
        if(!rc&&memcmp(b,p,part))rc=verify?IFS_FS_CORRUPT:IFS_FS_IO_ERROR;
        off+=part;p+=part;n-=part;
    }
    release(v,b);return rc;
}
static int disk_block(const Volume *v,const File *f,unsigned j,uint8_t *out)
{
    unsigned b=ptr_at(f,j);
    if(j>=f->capacity||b<FIRST||b>=v->state->end)return IFS_FS_CORRUPT;
    int rc=rd(v,(uint64_t)b*B,out,B);if(rc)return rc;
    uint64_t sums[4];sum_record(out,sums);
    return memcmp(f->tag[j].sum,sums,sizeof(sums))?IFS_FS_CORRUPT:0;
}
static int add_run(File *f,unsigned b,unsigned n)
{
    if(!n)return 0;
    if(f->count){
        Run *last=f->run+f->count-1;
        if(last->at+last->n==b){last->n+=n;return 0;}
    }
    if(f->count>=f->capacity)return IFS_FS_NO_SPACE;
    f->run[f->count++]=(Run){b,n};return 0;
}

static int metadata(const Volume *v,const LdZfsSummary *summary,const uint8_t *bp,
                    unsigned type,unsigned level,unsigned want,uint8_t **p)
{
    LdZfsByteOrder order=0;uint32_t n=0;
    int rc=zfs_read_metadata_v2(v->h,summary,bp,LD_ZFS_BYTE_ORDER_LITTLE,type,level,p,&n,&order);
    if(!rc&&(n!=want||order!=LD_ZFS_BYTE_ORDER_LITTLE)){
        release(v,*p);*p=NULL;return IFS_FS_CORRUPT;
    }
    return rc;
}
static int walk(const Volume *v,const LdZfsSummary *summary,State *s,File *f,
                const uint8_t *bp,unsigned level,unsigned first,unsigned n)
{
    if(!level){
        uint64_t sector=get64(bp+8);
        if(n!=1||first>=f->capacity||sector>=(s->asize/512)||
           !get64(bp+80)||get64(bp+80)>s->txg)return IFS_FS_CORRUPT;
        /* Other writers can choose different record sizes, compression
         * and any ashift-aligned DVA. Never rewrite those as fixed runs. */
        uint64_t prop=get64(bp+48);
        if(sector%(B/512) || (prop&0xffffu)!=B/512-1u ||
           ((prop>>32u)&255u)!=2u || ((prop>>40u)&255u)!=7u)return IFS_FS_UNSUPPORTED;
        unsigned b=(unsigned)(START/B+sector/(B/512));
        if(b<FIRST||b>=s->end)return IFS_FS_CORRUPT;
        f->tag[first].txg=get64(bp+80);
        for(unsigned j=0;j<4;j++)f->tag[first].sum[j]=get64(bp+96+j*8);
        return add_run(f,b,1);
    }
    uint8_t *page=NULL;
    int rc=metadata(v,summary,bp,19,level,INDIRECT,&page);
    if(rc)return rc;
    unsigned span=child_span(level);
    if(n>span*FAN)rc=IFS_FS_CORRUPT;
    for(unsigned i=0;!rc&&i<n;i+=span)
        rc=walk(v,summary,s,f,page+(i/span)*128,level-1,first+i,n-i<span?n-i:span);
    release(v,page);return rc;
}
static int decode(const Volume *v,State *s)
{
    memset(s,0,sizeof(*s));
    LdZfsSummary summary;
    int rc=zfs_read_summary_host_v2(v->h,&summary);if(rc)return rc;
    if(!summary.single_leaf_supported||summary.byte_order!=LD_ZFS_BYTE_ORDER_LITTLE||
       summary.uberblock_version!=1||summary.uberblock_txg<TXG||summary.ashift!=12||
       summary.top_vdev_asize!=v->h->volume_bytes-START-2*LABEL||
       summary.metaslab_shift!=shift_for(summary.top_vdev_asize))return IFS_FS_UNSUPPORTED;
    /* A legacy pool may have been imported, updated and exported by
     * OpenZFS. Its version and GUIDs remain unchanged. The offline writer
     * requires a 4 KiB uncompressed MOS with three adjacent copies in the
     * transaction's reserved region. Other layouts require the ZPL reader,
     * which checks the exported state and verifies the MOS independently. */
    uint64_t base=(summary.uberblock_txg&1u)*PLAN;
    if(summary.root_lsize!=BLK||summary.root_psize!=BLK||
       summary.root_compression!=2||summary.root_checksum!=7||
       summary.root_logical_birth!=summary.uberblock_txg||
       summary.root_offset<base||summary.root_offset>base+PLAN-3u*BLK)
        return IFS_FS_UNSUPPORTED;
    uint8_t dva[48];
    rc=rd(v,summary.uberblock_magic_offset+40,dva,sizeof(dva));if(rc)return rc;
    for(unsigned i=0;i<3;i++)
        if(get64(dva+i*16)!=BLK/512||
           get64(dva+i*16+8)!=(summary.root_offset+i*BLK)/512)
            return IFS_FS_UNSUPPORTED;
    s->txg=summary.uberblock_txg;s->asize=summary.top_vdev_asize;
    s->pool=summary.pool_guid;s->leaf=summary.leaf_guid;s->end=usable(s->asize);
    uint8_t header[160],dn[512];
    rc=rd(v,16384,header,sizeof(header));if(rc)return rc;
    /* XDR header, fixed version pair and the name pair. The complete
     * label configuration is checked against all four copies below. */
    unsigned len=infiltratr_load_be32(header+72);
    if(!len||len>63)return IFS_FS_UNSUPPORTED;
    memcpy(s->name,header+76,len);
    if(!valid_name(s->name))return IFS_FS_UNSUPPORTED;
    LdZfsByteOrder order;
    rc=zfs_read_mos_dnode_host_v2(v->h,9,dn,&order);if(rc)return rc;
    if(order!=LD_ZFS_BYTE_ORDER_LITTLE||dn[0]!=16||dn[3]!=1)return IFS_FS_UNSUPPORTED;
    s->created=get64(dn+192+48);s->guid=get64(dn+192+112);
    uint8_t *obj=NULL,*table=NULL,*master=NULL,*dir=NULL;
    uint64_t id=0;uint32_t bytes=0;
    rc=zfs_read_root_dataset_host_v2(v->h,&id,&obj,&bytes,&order);if(rc)return rc;
    if(order!=LD_ZFS_BYTE_ORDER_LITTLE||id!=9||bytes!=BLK)rc=IFS_FS_UNSUPPORTED;
    if(!rc)rc=metadata(v,&summary,obj+64,10,0,MOS_TABLE,&table);
    if(!rc)rc=metadata(v,&summary,table+512+64,21,0,BLK,&master);
    if(!rc)rc=metadata(v,&summary,table+1536+64,20,0,BLK,&dir);
    if(!rc&&(get64(master)!=UINT64_C(0x8000000000000003)||
             get64(dir)!=UINT64_C(0x8000000000000003)))rc=IFS_FS_UNSUPPORTED;
    if(!rc)s->fsid=get64(master+8);
    for(unsigned offset=64;!rc&&offset<BLK;offset+=64){
        const uint8_t *item=dir+offset;if(!item[14])continue;
        uint64_t ino=get64(item);
        if(ino<4||ino>=4+FILES){rc=IFS_FS_UNSUPPORTED;break;}
        File *f=s->file+(ino-4);
        const uint8_t *d=table+ino*512,*z=d+192;
        unsigned l=0;while(l<50&&item[14+l])l++;
        if(d[0]==20||d[3]>1){rc=IFS_FS_UNSUPPORTED;break;}
        if(f->len||!legal((const char *)item+14,l)||d[0]!=19||d[3]!=1||
           get64(z+80)>(uint64_t)(s->end-FIRST)*B){rc=IFS_FS_CORRUPT;break;}
        f->len=l;memcpy(f->name,item+14,l);f->size=(unsigned)get64(z+80);
        f->stamp=get64(z);f->generation=get64(z+64);
        unsigned n=blocks(f->size),level=level_for(n);
        rc=resize_records(v,f,n);if(rc)break;
        if(d[2]!=level+1){rc=IFS_FS_CORRUPT;break;}
        if(n)rc=walk(v,&summary,s,f,d+64,level,0,n);
    }
    release(v,obj);release(v,table);release(v,master);release(v,dir);return rc;
}
