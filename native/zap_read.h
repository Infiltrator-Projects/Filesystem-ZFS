/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native ZAP traversal. The pointer table refers to each leaf once per
 * hash prefix. Consume entire runs, checking their length and leaf prefix.
 * Integer arrays are big endian even when the enclosing leaf is little endian.
 */
typedef int (*ZapVisit)(void *,const char *,const uint8_t *,unsigned,unsigned);
static int zap_array(const uint8_t *pool,unsigned count,LdZfsByteOrder order,
                     unsigned slot,uint8_t *p,unsigned bytes)
{
    if((uint64_t)bytes>21ull*count)return IFS_FS_CORRUPT;
    while(bytes){
        if(slot>=count)return IFS_FS_CORRUPT;
        const uint8_t *a=pool+24u*slot;
        if(*a!=251u)return IFS_FS_CORRUPT;
        unsigned n=bytes>21u?21u:bytes;
        memcpy(p,a+1u,n);p+=n;bytes-=n;
        slot=word16(a+22u,order);
    }
    return slot==65535u?0:IFS_FS_CORRUPT;
}
static int zap_leaf(const IfsFsHostRuntimeV2 *h,const uint8_t *p,uint32_t bytes,
                    LdZfsByteOrder order,uint64_t index,unsigned shift,
                    uint64_t *run,uint64_t *total,ZapVisit visit,void *arg)
{
    if(bytes<512u || (bytes&(bytes-1u)) ||
       word64(p,order)!=UINT64_C(0x8000000000000000) ||
       word32(p+24u,order)!=0x2ab1eafu)return IFS_FS_CORRUPT;
    unsigned bits=word16(p+32u,order);
    if(bits>shift)return IFS_FS_CORRUPT;
    *run=UINT64_C(1)<<(shift-bits);
    if(index%*run || word64(p+16u,order)!=index/ *run)return IFS_FS_CORRUPT;
    unsigned start=48u+bytes/16u,count=(bytes-start)/24u;
    unsigned expected=word16(p+30u,order),seen=0;
    if(count>65535u || expected>count)return IFS_FS_CORRUPT;
    const uint8_t *pool=p+start;
    for(unsigned i=0;i<count;++i){
        const uint8_t *e=pool+i*24u;
        if(*e==251u || *e==253u)continue;
        if(*e!=252u || ++seen>expected)return IFS_FS_CORRUPT;
        unsigned n=word16(e+6u,order),width=e[1],size=word16(e+10u,order);
        if(!n || (width!=1u && width!=2u && width!=4u && width!=8u) ||
           n+size*width>count*21u)return IFS_FS_CORRUPT;
        uint8_t *buf=h->allocate(h->context,n+size*width);
        if(!buf)return IFS_FS_NO_MEMORY;
        int rc=zap_array(pool,count,order,word16(e+4u,order),buf,n);
        if(!rc && (buf[n-1u] || strlen((const char*)buf)!=n-1u))rc=IFS_FS_CORRUPT;
        if(!rc && size)rc=zap_array(pool,count,order,word16(e+8u,order),buf+n,size*width);
        if(!rc)rc=visit(arg,(const char*)buf,buf+n,width,size);
        h->release(h->context,buf);
        if(rc)return rc;
    }
    *total+=seen;
    return seen==expected?0:IFS_FS_CORRUPT;
}
static int zap_walk(const IfsFsHostRuntimeV2 *h,const LdZfsSummary *s,
                    const uint8_t dn[512],LdZfsByteOrder order,ZapVisit visit,void *arg)
{
    uint8_t *head=NULL,*table=NULL,*leaf=NULL;
    uint32_t bytes=0,n=0;
    LdZfsByteOrder ho=0,to=0,lo=0;
    int rc=object_block(h,s,dn,order,0,&head,&bytes,&ho);
    if(rc)return rc;
    uint64_t kind=word64(head,ho);
    if(kind==UINT64_C(0x8000000000000003)){
        if(word64(dn+16u,order)){rc=IFS_FS_CORRUPT;goto done;}
        for(unsigned i=64u;i<bytes;i+=64u){
            const char *key=(const char*)head+i+14u;
            if(!*key)continue;
            unsigned len=0;while(len<50u && key[len])len++;
            if(len==50u){rc=IFS_FS_CORRUPT;goto done;}
            uint8_t value[8];infiltratr_store_be64(value,word64(head+i,ho));
            rc=visit(arg,key,value,8u,1u);
            if(rc)goto done;
        }
        goto done;
    }
    if(kind!=UINT64_C(0x8000000000000001) || word64(head+8u,ho)!=UINT64_C(0x2f52ab2ab)){
        rc=IFS_FS_CORRUPT;goto done;
    }
    /* Binary-key ZAPs have different name element widths. */
    if(word64(head+96u,ho)&2u){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint64_t base=word64(head+16u,ho),blocks=word64(head+24u,ho),shift=word64(head+32u,ho);
    uint64_t last=word64(dn+16u,order),num=word64(head+64u,ho);
    if(shift>63u || !num || num>last || !bytes || (bytes&(bytes-1u))){
        rc=IFS_FS_CORRUPT;goto done;
    }
    uint64_t entries=UINT64_C(1)<<shift;
    if(base ? (base>last || !blocks || blocks>last-base+1u ||
               entries%(bytes/8u) || blocks!=entries/(bytes/8u)) :
              (blocks || entries!=bytes/16u)){rc=IFS_FS_CORRUPT;goto done;}
    uint64_t end=0,current=0,leaves=0,total=0;
    for(uint64_t i=0;i<entries;i++){
        uint64_t id;
        if(base){
            unsigned j=(unsigned)(i%(bytes/8u));
            if(!j){
                if(table){h->release(h->context,table);table=NULL;}
                rc=object_block(h,s,dn,order,base+i/(bytes/8u),&table,&n,&to);
                if(rc)goto done;
            }
            id=word64(table+8u*j,to);
        }else id=word64(head+bytes/2u+8u*i,ho);
        if(i<end){
            if(id!=current){rc=IFS_FS_CORRUPT;goto done;}
            continue;
        }
        if(!id || id>last || ++leaves>num){rc=IFS_FS_CORRUPT;goto done;}
        rc=object_block(h,s,dn,order,id,&leaf,&n,&lo);
        if(rc)goto done;
        uint64_t run=0;
        rc=zap_leaf(h,leaf,n,lo,i,(unsigned)shift,&run,&total,visit,arg);
        h->release(h->context,leaf);leaf=NULL;
        if(rc)goto done;
        current=id;end=i+run;
    }
    if(leaves!=num || total!=word64(head+72u,ho))rc=IFS_FS_CORRUPT;
done:
    if(table)h->release(h->context,table);
    h->release(h->context,head);
    return rc==IFS_FS_NOT_FOUND?IFS_FS_CORRUPT:rc;
}
typedef struct {const char *key;uint64_t value;int found;} ZapScalar;
static int scalar_entry(void *arg,const char *key,const uint8_t *data,unsigned width,unsigned count)
{
    ZapScalar *q=arg;
    if(strcmp(q->key,key))return 0;
    if(q->found || width!=8u || count!=1u)return IFS_FS_CORRUPT;
    q->found=1;q->value=infiltratr_load_be64(data);return 0;
}
static int zap_lookup(const IfsFsHostRuntimeV2 *h,const LdZfsSummary *s,
                      const uint8_t dn[512],LdZfsByteOrder order,const char *name,uint64_t *value)
{
    ZapScalar q={.key=name};
    int rc=zap_walk(h,s,dn,order,scalar_entry,&q);
    *value=rc?0u:q.value;
    return rc?rc:q.found?0:IFS_FS_NOT_FOUND;
}
