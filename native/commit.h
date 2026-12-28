/* SPDX-License-Identifier: GPL-3.0-or-later */
static uint64_t label_base(const State *s,unsigned i)
{return i<2?(uint64_t)i*LABEL:START+s->asize+(i-2u)*LABEL;}
static uint64_t uber_at(const State *s,unsigned i,uint64_t txg)
{return label_base(s,i)+131072u+(txg%32u)*BLK;}
static void uber(const State *s,unsigned i,const uint8_t *root,uint8_t *u)
{
    memset(u,0,BLK);
    le64(u,UINT64_C(0xbab10c));le64(u+8,1);le64(u+16,s->txg);
    le64(u+24,s->pool+s->leaf);le64(u+32,s->created);memcpy(u+40,root,128);
    le64(u+168,1);seal(u,BLK,uber_at(s,i,s->txg));
}
static int compare_labels(const Volume *v,const State *s,const uint8_t *root,unsigned *stale)
{
    uint8_t *config=reserve(v,CONFIG);if(!config)return IFS_FS_NO_MEMORY;
    int rc=0;*stale=0;
    for(unsigned i=0;!rc&&i<4;i++){
        memset(config,0,CONFIG);
        if(!pool_config(config,CONFIG-40,s->name,s->pool,s->leaf,s->asize,0)){
            rc=IFS_FS_CORRUPT;break;
        }
        uint64_t off=label_base(s,i)+16384;
        seal(config,CONFIG,off);rc=page_io(v,off,config,CONFIG,1);if(rc)break;
        uint8_t actual[BLK],want[BLK];
        uint64_t pos=uber_at(s,i,s->txg);
        rc=rd(v,pos,actual,BLK);if(rc)break;
        uber(s,i,root,want);
        if(!memcmp(actual,want,BLK))continue;
        if(s->txg==TXG){rc=IFS_FS_CORRUPT;break;}
        /* A missing publication is repairable only if the previous
         * TXG's own offset-sealed uberblock is still present. */
        pos=uber_at(s,i,s->txg-1);rc=rd(v,pos,actual,BLK);if(rc)break;
        memcpy(want,actual,BLK);seal(want,BLK,pos);
        if(get64(actual)!=0xbab10c||get64(actual+16)!=s->txg-1||
           get64(actual+24)!=s->pool+s->leaf||memcmp(actual,want,BLK)){
            rc=IFS_FS_CORRUPT;break;
        }
        *stale|=1u<<i;
    }
    release(v,config);return rc?rc:*stale==15?IFS_FS_CORRUPT:0;
}
static int publish_copies(Volume *v,State *s,const uint8_t *root,unsigned mask)
{
    for(unsigned k=0;k<4;k++){
        unsigned i=(k+2)%4;
        if(!(mask&(1u<<i)))continue;
        uint8_t page[BLK];uber(s,i,root,page);
        int rc=page_io(v,uber_at(s,i,s->txg),page,BLK,0);if(rc)return rc;
        rc=barrier(v);if(rc)return rc;
    }
    return 0;
}
static int verify_state(Volume *v,State *s,unsigned *stale,uint8_t *root)
{
    Txn p={.data=reserve(v,PLAN)};if(!p.data)return IFS_FS_NO_MEMORY;
    int rc=build_transaction(&p,s,root);
    if(!rc)rc=page_io(v,START+p.base,p.data,p.used,1);
    if(!rc)rc=compare_labels(v,s,root,stale);
    release(v,p.data);return rc;
}
static int commit_state(Volume *v,State *s)
{
    if(s->txg>=UINT64_MAX-1)return IFS_FS_NO_SPACE;
    s->txg++;
    uint8_t root[128];
    Txn p={.data=reserve(v,PLAN)};if(!p.data)return IFS_FS_NO_MEMORY;
    int rc=build_transaction(&p,s,root);
    if(!rc){v->dirty=2;rc=barrier(v);}
    if(!rc)rc=page_io(v,START+p.base,p.data,p.used,0);
    if(!rc)rc=barrier(v);
    if(!rc)rc=publish_copies(v,s,root,15);
    if(!rc)v->dirty=0;
    release(v,p.data);return rc;
}
static int check_impl(Volume *v,uint32_t flags,uint64_t *errors)
{
    if(!errors||flags)return IFS_FS_INVALID;
    *errors=0;
    if(v->reader)return IFS_FS_UNSUPPORTED;
    int rc=drain(v);if(rc)return rc;
    uint8_t root[128];unsigned stale=0;
    rc=verify_state(v,v->state,&stale,root);
    if(!rc&&stale)rc=IFS_FS_CORRUPT;
    if(rc==IFS_FS_CORRUPT)*errors=1;
    return rc;
}
static int recover_impl(Volume *v,uint32_t flags,uint64_t *count)
{
    if(!count||flags)return IFS_FS_INVALID;
    *count=0;
    if(v->h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    if(v->plan||v->dirty==2)return IFS_FS_BUSY;
    if(!v->dirty)return drain(v);
    uint8_t root[128];unsigned stale=0;
    int rc=verify_state(v,v->state,&stale,root);if(rc)return rc;
    if(stale!=v->stale)return IFS_FS_CORRUPT;
    rc=publish_copies(v,v->state,root,stale);if(rc)return rc;
    v->dirty=v->stale=0;
    uint64_t errors=0;rc=check_impl(v,0,&errors);
    if(!rc)for(unsigned i=0;i<4;i++)*count+=(stale>>i)&1u;
    return rc;
}
