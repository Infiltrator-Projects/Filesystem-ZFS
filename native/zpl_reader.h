/* SPDX-License-Identifier: GPL-3.0-or-later
 * Read a committed ZPL tree without synthesising a new MOS. The writer
 * owns a different state type and never sees a foreign dataset.
 */
#include "zpl_attributes.h"
int zfs_reader_open(ZfsReader *r,const IfsFsHostRuntimeV2 *h)
{
    if(!(h->capabilities&IFS_FS_HOST_READ_ONLY))return IFS_FS_ACCESS;
    memset(r,0,sizeof(*r));r->h=h;
    int rc=zfs_read_summary_host_v2(h,&r->pool);
    if(rc)return rc;
    if(!r->pool.exported)return IFS_FS_UNSUPPORTED;
    uint8_t *obj=NULL;uint32_t bytes=0;uint64_t id=0;
    rc=zfs_read_root_dataset_host_v2(h,&id,&obj,&bytes,&r->order);
    if(rc)return rc;
    /* An outstanding intent log requires pool import and replay. */
    if(word64(obj+512u,r->order) || word64(obj+528u,r->order) ||
       word64(obj+536u,r->order))rc=IFS_FS_UNSUPPORTED;
    if(!rc)memcpy(r->meta,obj,512u);
    h->release(h->context,obj);
    if(rc)return rc;
    uint8_t dn[512];LdZfsByteOrder o=0;uint64_t version=0;
    rc=zpl_dnode(r,1u,21u,dn,&o);
    if(!rc)rc=zap_lookup(h,&r->pool,dn,o,"VERSION",&version);
    if(!rc && (!version || version>5u))rc=IFS_FS_UNSUPPORTED;
    if(!rc)rc=zap_lookup(h,&r->pool,dn,o,"ROOT",&r->root);
    if(!rc && version>=5u){
        uint64_t sa=0;
        rc=zap_lookup(h,&r->pool,dn,o,"SA_ATTRS",&sa);
        if(!rc)rc=zpl_dnode(r,sa,45u,dn,&o);
        if(!rc)rc=zap_lookup(h,&r->pool,dn,o,"REGISTRY",&r->registry);
        if(!rc)rc=zap_lookup(h,&r->pool,dn,o,"LAYOUTS",&r->layouts);
    }
    ZplNode root;
    if(!rc)rc=zpl_node(r,r->root,&root);
    if(!rc && root.type!=IFS_FS_ENTRY_DIRECTORY)rc=IFS_FS_CORRUPT;
    return rc==IFS_FS_NOT_FOUND?IFS_FS_CORRUPT:rc;
}
typedef struct {
    const char *match;
    unsigned skip;
    char name[256];
    uint64_t id;
} ZplEntry;
static int zpl_entry(void *arg,const char *key,const uint8_t *data,unsigned width,unsigned count)
{
    ZplEntry *q=arg;
    if(width!=8u || count!=1u || !*key || strchr(key,'/'))return IFS_FS_CORRUPT;
    if(q->match){
        if(strcmp(q->match,key))return 0;
        if(q->id)return IFS_FS_CORRUPT;
    }else{
        if(q->id)return 0;
        if(q->skip){--q->skip;return 0;}
    }
    q->id=infiltratr_load_be64(data)&UINT64_C(0xffffffffffff);
    if(!q->id)return IFS_FS_CORRUPT;
    size_t n=strlen(key);
    if(n>=sizeof(q->name))return IFS_FS_UNSUPPORTED;
    memcpy(q->name,key,n+1u);return 0;
}
static int zpl_child(const ZfsReader *r,ZplNode *node,ZplEntry *q)
{
    if(node->type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_NOT_FOUND;
    int rc=zap_walk(r->h,&r->pool,node->dn,node->order,zpl_entry,q);
    if(rc)return rc;
    if(!q->id)return q->match?IFS_FS_NOT_FOUND:IFS_FS_END;
    return zpl_node(r,q->id,node);
}
static int zpl_path(const ZfsReader *r,const char *path,ZplNode *node,char *name)
{
    if(!path || *path!='/')return IFS_FS_INVALID;
    int rc=zpl_node(r,r->root,node);
    name[0]='/';name[1]=0;
    for(const char *p=path+1;!rc && *p;){
        const char *end=strchr(p,'/');
        size_t n=end?(size_t)(end-p):strlen(p);
        if(!n || n>255u || (n==1u && *p=='.') ||
           (n==2u && p[0]=='.' && p[1]=='.'))return IFS_FS_INVALID;
        memcpy(name,p,n);name[n]=0;
        ZplEntry q={.match=name};
        rc=zpl_child(r,node,&q);
        if(!end)break;
        p=end+1;
        if(!*p && !rc && node->type!=IFS_FS_ENTRY_DIRECTORY)return IFS_FS_NOT_FOUND;
    }
    return rc;
}
int zfs_reader_entry(const ZfsReader *r,const char *path,unsigned list,unsigned index,IfsFsEntryV2 *e)
{
    ZplNode node;char name[256];
    int rc=zpl_path(r,path,&node,name);
    if(!rc && list){
        ZplEntry q={.skip=index};
        rc=zpl_child(r,&node,&q);
        if(!rc)memcpy(name,q.name,strlen(q.name)+1u);
    }
    if(rc)return rc;
    unsigned n=(unsigned)strlen(name);
    if(n>=e->name_capacity)return IFS_FS_NO_SPACE;
    memcpy(e->name,name,n+1u);e->name_bytes=n;
    e->type=node.type;e->size_bytes=node.size;e->attributes=0;return 0;
}
int zfs_reader_read(const ZfsReader *r,const char *path,uint64_t at,void *dst,unsigned n)
{
    ZplNode node;char name[256];
    int rc=zpl_path(r,path,&node,name);
    if(rc)return rc;
    if(node.type!=IFS_FS_ENTRY_FILE || at>node.size || n>node.size-at)return IFS_FS_INVALID;
    const uint32_t blocksize=(uint32_t)word16(node.dn+8u,node.order)*512u;
    if(!blocksize && n)return IFS_FS_CORRUPT;
    uint8_t *out=dst;
    while(n){
        uint32_t skip=(uint32_t)(at%blocksize),take=blocksize-skip;
        if(take>n)take=n;
        uint8_t *p=NULL;uint32_t bytes=0;LdZfsByteOrder o=0;
        rc=object_block(r->h,&r->pool,node.dn,node.order,at/blocksize,&p,&bytes,&o);
        if(rc==IFS_FS_NOT_FOUND)memset(out,0,take);
        else if(rc)return rc;
        else{memcpy(out,p+skip,take);r->h->release(r->h->context,p);}
        out+=take;at+=take;n-=take;
    }
    return 0;
}
