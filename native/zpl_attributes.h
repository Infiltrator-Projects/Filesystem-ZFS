/* SPDX-License-Identifier: GPL-3.0-or-later
 * Resolve ZPL system attributes through their on-disk registration and
 * layout tables. Numeric IDs and offsets can differ between datasets.
 */
typedef struct {
    uint16_t id,len;
    unsigned seen,field;
} ZplField;
typedef struct {
    const IfsFsHostRuntimeV2 *h;
    char key[5];
    ZplField *fields;
    unsigned count;
} ZplLayout;
static int layout_entry(void *arg,const char *name,const uint8_t *data,unsigned width,unsigned count)
{
    ZplLayout *q=arg;
    if(strcmp(name,q->key))return 0;
    if(q->fields || width!=2u || !count)return IFS_FS_CORRUPT;
    q->fields=q->h->allocate(q->h->context,count*sizeof(ZplField));
    if(!q->fields)return IFS_FS_NO_MEMORY;
    q->count=count;
    for(unsigned i=0;i<count;++i)
        q->fields[i]=(ZplField){.id=infiltratr_load_be16(data+2u*i)};
    return 0;
}
static int registration_entry(void *arg,const char *name,const uint8_t *data,unsigned width,unsigned count)
{
    ZplLayout *q=arg;
    if(width!=8u || count!=1u)return IFS_FS_CORRUPT;
    uint64_t info=infiltratr_load_be64(data);
    unsigned field=!strcmp(name,"ZPL_MODE")?1u:!strcmp(name,"ZPL_SIZE")?2u:0u;
    for(unsigned i=0;i<q->count;++i){
        ZplField *f=q->fields+i;
        if(f->id!=(uint16_t)info)continue;
        if(f->seen++)return IFS_FS_CORRUPT;
        f->len=(uint16_t)(info>>24u);
        f->field=field;
    }
    return 0;
}
static int zpl_dnode(const ZfsReader *r,uint64_t id,unsigned type,uint8_t *dn,LdZfsByteOrder *o)
{
    int rc=object_dnode(r->h,&r->pool,r->meta,r->order,id,dn,o);
    if(rc==IFS_FS_NOT_FOUND)return IFS_FS_CORRUPT;
    return rc?rc:type && dn[0]!=type?IFS_FS_CORRUPT:0;
}
static int zpl_sa(const ZfsReader *r,const uint8_t *bonus,unsigned len,LdZfsByteOrder o,
                  uint64_t *mode,uint64_t *size)
{
    if(!r->registry || !r->layouts)return IFS_FS_CORRUPT;
    if(len<8u || word32(bonus,o)!=0x2f505au)return IFS_FS_CORRUPT;
    unsigned header=word16(bonus+4u,o),number=header&1023u,bytes=(header>>10u)*8u;
    if(bytes<8u || bytes>len)return IFS_FS_CORRUPT;
    ZplLayout q={.h=r->h};
    unsigned digits=number>=1000u?4u:number>=100u?3u:number>=10u?2u:1u;
    while(digits){q.key[--digits]=(char)('0'+number%10u);number/=10u;}
    uint8_t dn[512];LdZfsByteOrder order=0;
    int rc=zpl_dnode(r,r->layouts,47u,dn,&order);
    if(!rc)rc=zap_walk(r->h,&r->pool,dn,order,layout_entry,&q);
    if(!rc && !q.fields)rc=IFS_FS_CORRUPT;
    if(!rc)rc=zpl_dnode(r,r->registry,46u,dn,&order);
    if(!rc)rc=zap_walk(r->h,&r->pool,dn,order,registration_entry,&q);
    unsigned off=bytes,var=6,found=0;
    for(unsigned i=0;!rc && i<q.count;i++){
        ZplField f=q.fields[i];
        if(!f.seen){rc=IFS_FS_CORRUPT;break;}
        unsigned n=f.len;
        if(!n){
            if(var+2u>bytes){rc=IFS_FS_CORRUPT;break;}
            n=word16(bonus+var,o);var+=2u;
        }
        if(off>len || n>len-off){rc=IFS_FS_CORRUPT;break;}
        if(f.field){
            if((found&f.field) || n!=8u){rc=IFS_FS_CORRUPT;break;}
            found|=f.field;
            if(f.field==1u)*mode=word64(bonus+off,o);
            else *size=word64(bonus+off,o);
        }
        off=(off+n+7u)&~7u;
    }
    if(q.fields)r->h->release(r->h->context,q.fields);
    return rc?rc:found==3u?0:IFS_FS_UNSUPPORTED;
}
typedef struct {
    uint8_t dn[512];
    LdZfsByteOrder order;
    uint64_t size;
    unsigned type;
} ZplNode;
static int zpl_node(const ZfsReader *r,uint64_t id,ZplNode *node)
{
    int rc=zpl_dnode(r,id,0,node->dn,&node->order);
    if(rc)return rc;
    const uint8_t *dn=node->dn,*bonus=dn+64u+128u*dn[3];
    LdZfsByteOrder o=node->order;
    unsigned len=word16(dn+10u,o);
    uint64_t mode=0;node->size=0;
    if(dn[4]==17u){
        if(len<264u)return IFS_FS_CORRUPT;
        mode=word64(bonus+72u,o);node->size=word64(bonus+80u,o);
    }else if(dn[4]==44u){
        rc=zpl_sa(r,bonus,len,o,&mode,&node->size);
        if(rc)return rc;
    }else return IFS_FS_UNSUPPORTED;
    if((mode&0170000u)==0040000u){
        if(dn[0]!=20u)return IFS_FS_CORRUPT;
        node->type=IFS_FS_ENTRY_DIRECTORY;node->size=0;
    }else if((mode&0170000u)==0100000u){
        if(dn[0]!=19u)return IFS_FS_CORRUPT;
        node->type=IFS_FS_ENTRY_FILE;
    }else return IFS_FS_UNSUPPORTED;
    return 0;
}
