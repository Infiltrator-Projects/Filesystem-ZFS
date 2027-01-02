/* SPDX-License-Identifier: GPL-3.0-or-later */
static int map_impl(Volume *v,const char *path,uint64_t first,IfsFsExtentV2 *out,
                    unsigned cap,unsigned *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0;
    if(!out||!cap)return IFS_FS_INVALID;
    if(!v->state)return IFS_FS_UNSUPPORTED;
    if(v->dirty)return IFS_FS_BUSY;
    int rc=drain(v);if(rc)return rc;
    const State *s=v->state;
    unsigned len;int i=lookup(s,path,&len);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    const File *f=s->file+i;uint64_t at=0;
    for(unsigned j=0;j<f->count&&*written<cap;j++){
        const Run *r=f->run+j;uint64_t n=(uint64_t)r->n*B;
        if(n>f->size-at)n=f->size-at;
        if(j>=first)out[(*written)++]=(IfsFsExtentV2){at,(uint64_t)r->at*B,n,0,0};
        at+=n;
    }
    return *written?0:IFS_FS_END;
}
SESSION_CALL(file_map,(void*h,const char*p,uint64_t a,IfsFsExtentV2*r,unsigned c,unsigned*n),map_impl(v,p,a,r,c,n))
#include <stdatomic.h>
/* Concurrent read-only mounts may request plans. Never issue an old
 * handle again, including after an exhausted identifier space. */
static _Atomic(uintptr_t) token;
static uintptr_t next_token(void)
{
    uintptr_t last=atomic_load(&token);
    while(last!=UINTPTR_MAX){
        if(atomic_compare_exchange_weak(&token,&last,last+1u))return last+1u;
    }
    return 0;
}
static int plan_impl(Volume *v,const char *path,uint32_t policy,void **out)
{
    if(!out)return IFS_FS_INVALID;
    *out=NULL;
    if(!path||path[0]!='/'||(policy&&policy!=10))return IFS_FS_INVALID;
    /* Analysis computes a plan without writing. Execution requires
     * a new plan on an exclusive writer mount. */
    if(!v->state)return IFS_FS_UNSUPPORTED;
    if(v->dirty||v->plan)return IFS_FS_BUSY;
    int rc=0;
    if(!(v->h->capabilities&IFS_FS_HOST_READ_ONLY)){rc=drain(v);if(rc)return rc;}
    State *s=clone_state(v);if(!s)return IFS_FS_NO_MEMORY;
    Plan *q=reserve(v,sizeof(*q));if(!q){discard(v,s);return IFS_FS_NO_MEMORY;}
    memset(q,0,sizeof(*q));
    unsigned len=0;
    int only=path[1]?lookup(s,path,&len):-1;
    if(path[1]&&only<0)rc=only==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    for(unsigned i=0;!rc&&i<FILES;i++){
        File *f=s->file+i;
        if(!f->size||(only>=0&&(unsigned)only!=i))continue;
        unsigned n=blocks(f->size),gap=policy?(n+9)/10:0;
        unsigned b=f->run[0].at;
        unsigned move=f->count!=1||!vacant(s,q,b+n,gap);
        if(move){
            b=choose(s,q,n+gap);
            if(!b){rc=IFS_FS_NO_SPACE;break;}
        }
        q->move[q->n++]=(Move){i,b,n,gap,f->size,move};
        if(move){f->count=1;f->run[0]=(Run){b,n};}
    }
    discard(v,s);
    if(!rc&&!(q->id=next_token()))rc=IFS_FS_BUSY;
    if(rc)release(v,q);
    else{v->plan=q;*out=(void *)q->id;}
    return rc;
}
static int run_plan(Volume *v,void *identity,uint64_t *moved)
{
    if(!v->plan)return IFS_FS_INVALID;
    Plan *q=v->plan;
    if(q->id!=(uintptr_t)identity)return IFS_FS_INVALID;
    if(v->h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    if(v->dirty||(!moved&&q->done!=q->n))return IFS_FS_BUSY;
    State *s=v->state;
    if(!moved){
        uint64_t errors=0;
        int rc=check_impl(v,0,&errors);if(rc)return rc;
    }
    for(unsigned j=0;j<q->n;j++){
        const Move *x=q->move+j;
        const File *f=s->file+x->file;
        if(f->size!=x->size)return IFS_FS_BUSY;
        if(moved&&j==q->done&&x->move){
            if(!vacant(s,NULL,x->start,x->count+x->gap))return IFS_FS_BUSY;
            int rc=replace(v,x->file,0,NULL,0,x->start,x->size);if(rc)return rc;
            *moved+=x->size;
        }
        if(f->count!=1||f->run[0].at!=x->start||f->run[0].n!=x->count||
           !vacant(s,NULL,x->start+x->count,x->gap))return IFS_FS_CORRUPT;
        if(moved&&j==q->done)q->done++;
    }
    return IFS_FS_OK;
}
static int execute_impl(Volume *h,void *id,uint64_t *bytes)
{
    if(!bytes)return IFS_FS_INVALID;
    *bytes=0;return run_plan(h,id,bytes);
}
static void file_release(void *h,void *id)
{
    void *raw=NULL;if(ifs_fs_session_lookup_v2(&sessions,h,0,&raw))return;
    Volume *v=raw;Plan *q=v->plan;
    if(q&&q->id==(uintptr_t)id){v->plan=NULL;release(v,q);}
    ifs_fs_session_return_v2(&sessions,&v->session);
}
static int space(Volume *v,uint64_t cursor,IfsFsAllocationRangeV2 *out,unsigned capacity,unsigned *written)
{
    if(!written)return IFS_FS_INVALID;
    *written=0;
    if(!out||!capacity||cursor>v->h->volume_bytes)return IFS_FS_INVALID;
    if(cursor==v->h->volume_bytes)return IFS_FS_END;
    if(!v->state)return IFS_FS_UNSUPPORTED;
    int rc=drain(v);if(rc)return rc;
    const State *s=v->state;
    unsigned n=0;
    while(cursor<v->h->volume_bytes){
        unsigned b=(unsigned)(cursor/B);
        unsigned state=IFS_FS_SPACE_RESERVED;
        if(b>=FIRST&&b<s->end)
            state=conflict_end(s,NULL,b,1)?IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE;
        uint64_t end=(uint64_t)(b+1)*B;
        if(n&&out[n-1].state==state)out[n-1].length+=end-cursor;
        else{
            if(n==capacity)break;
            out[n++]=(IfsFsAllocationRangeV2){cursor,end-cursor,state,0};
        }
        cursor=end;
    }
    *written=n;return 0;
}
SESSION_CALL(file_plan,(void*h,const char*p,uint32_t f,void**out),plan_impl(v,p,f,out))
SESSION_CALL(file_execute,(void*h,void*id,uint64_t*count),execute_impl(v,id,count))
SESSION_CALL(file_verify,(void*h,void*id),run_plan(v,id,NULL))
SESSION_CALL(allocation_map,(void*h,uint64_t a,IfsFsAllocationRangeV2*r,uint32_t c,uint32_t*n),space(v,a,r,c,n))
const IfsFsAllocationOpsV2 allocation_ops={
    .header={2,sizeof(allocation_ops),IFS_FS_GROUP_ALLOCATION,0,IFS_FS_ALLOCATION_MAP},.map=allocation_map};
const IfsFsDefragOpsV2 defrag_ops={
    .header={2,sizeof(defrag_ops),IFS_FS_GROUP_DEFRAG,0,IFS_FS_DEFRAG_ALL},
    .map=file_map,.plan=file_plan,.execute=file_execute,.verify=file_verify,
    .recover=recover_volume,.release_plan=file_release};
