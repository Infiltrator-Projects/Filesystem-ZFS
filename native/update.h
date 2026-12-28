/* SPDX-License-Identifier: GPL-3.0-or-later */
static void zero_bytes(void *p,unsigned n){memset(p,0,n);}
static int writable(const Volume *v)
{
    if((v->h->capabilities&IFS_FS_HOST_READ_ONLY)||!v->state)return IFS_FS_ACCESS;
    return (v->dirty||v->plan)?IFS_FS_BUSY:0;
}
static int lookup(const State *s,const char *path,unsigned *len)
{
    if(!path||*path!='/')return -2;
    unsigned n=0;while(n<=NAME_LIMIT&&path[n+1])n++;
    if(!legal(path+1,n))return -2;
    *len=n;
    for(unsigned j=0;j<FILES;j++)if(s->file[j].len==n&&
        !memcmp((const uint8_t *)s->file[j].name,(const uint8_t *)path+1,n))return (int)j;
    return -1;
}
static State *clone_state(const Volume *v)
{
    State *s=reserve(v,sizeof(*s));if(!s)return NULL;
    memcpy(s,v->state,sizeof(*s));
    for(unsigned i=0;i<FILES;i++){
        File *f=s->file+i;
        f->run=NULL;f->tag=NULL;f->capacity=0;f->count=0;
    }
    for(unsigned i=0;i<FILES;i++){
        File *f=s->file+i;
        const File *old=v->state->file+i;
        unsigned n=blocks(f->size);
        if(!n)continue;
        if(resize_records(v,f,n)){discard(v,s);return NULL;}
        memcpy(f->tag,old->tag,n*sizeof(Tag));
        memcpy(f->run,old->run,old->count*sizeof(Run));
        f->count=old->count;
    }
    return s;
}
static int submit(Volume *v,State *s)
{
    int rc=commit_state(v,s);
    if(rc)discard(v,s);
    else{
        release_files(v,v->state);
        memcpy(v->state,s,sizeof(*s));release(v,s);
    }
    return rc;
}
static int change_entry(Volume *v,const char *src,const char *dest,uint32_t type)
{
    int rc=writable(v);if(rc)return rc;
    rc=drain(v);if(rc)return rc;
    if(type!=IFS_FS_ENTRY_FILE)return IFS_FS_UNSUPPORTED;
    const State *s=v->state;unsigned n=0;
    int i=lookup(s,src,&n);if(i==-2)return IFS_FS_INVALID;
    if(dest){
        if(i<0)return IFS_FS_NOT_FOUND;
        int other=lookup(s,dest,&n);
        if(other==-2)return IFS_FS_INVALID;
        if(other>=0&&other!=i)return IFS_FS_EXISTS;
        if(other==i)return 0;
    }else{
        if(i>=0)return IFS_FS_EXISTS;
        for(i=0;i<FILES&&s->file[i].len;i++){}
        if(i==FILES)return IFS_FS_NO_SPACE;
    }
    State *next=clone_state(v);if(!next)return IFS_FS_NO_MEMORY;
    File *f=next->file+i;
    if(!dest){f->stamp=now(v);f->generation=next->txg+1;}
    memset(f->name,0,sizeof(f->name));
    f->len=n;memcpy(f->name,(dest?dest:src)+1,n+1);
    return submit(v,next);
}
static int remove_impl(Volume *v,const char *path)
{
    int rc=writable(v);if(rc)return rc;
    rc=drain(v);if(rc)return rc;
    unsigned n=0;int i=lookup(v->state,path,&n);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    State *s=clone_state(v);if(!s)return IFS_FS_NO_MEMORY;
    release(v,s->file[i].run);release(v,s->file[i].tag);
    zero_bytes(s->file+i,sizeof(File));return submit(v,s);
}
/* A candidate span may intersect several files or previous plan
 * reservations. Advance past the entire conflict and check again. */
typedef struct {unsigned file,start,count,gap,size,move;} Move;
typedef struct {uintptr_t id;unsigned done,n;Move move[FILES];} Plan;
static unsigned overlap(unsigned b,unsigned n,unsigned a,unsigned len)
{return n&&len&&b<a+len&&a<b+n?a+len:0;}
static unsigned conflict_end(const State *s,const Plan *q,unsigned b,unsigned n)
{
    unsigned end=0;
    for(unsigned i=0;i<FILES;i++){
        const File *f=s->file+i;
        for(unsigned j=0;j<f->count;j++){
            unsigned next=overlap(b,n,f->run[j].at,f->run[j].n);
            if(next>end)end=next;
        }
    }
    if(q)for(unsigned j=0;j<q->n;j++){
        const Move *x=q->move+j;
        unsigned next=overlap(b,n,x->start,x->count+x->gap);
        if(next>end)end=next;
    }
    return end;
}
static unsigned choose(const State *s,const Plan *q,unsigned n)
{
    unsigned b=FIRST;
    while(b<s->end&&n<=s->end-b){
        unsigned next=conflict_end(s,q,b,n);if(!next)return b;
        b=next;
    }
    return 0;
}
static int vacant(const State *s,const Plan *q,unsigned b,unsigned n)
{return b>=FIRST&&b<=s->end&&n<=s->end-b&&!conflict_end(s,q,b,n);}
static int subrange(const File *f,File *next,unsigned start,unsigned end)
{
    unsigned at=0;
    for(unsigned j=0;j<f->count&&at<end;j++){
        unsigned stop=at+f->run[j].n,a=at>start?at:start,b=stop<end?stop:end;
        if(a<b){int rc=add_run(next,f->run[j].at+a-at,b-a);if(rc)return rc;}
        at=stop;
    }
    return at<end?IFS_FS_CORRUPT:0;
}
static int replace(Volume *v,unsigned i,uint64_t at,const uint8_t *src,
                   unsigned n,unsigned dest,unsigned size)
{
    const State *before=v->state;const File *old=before->file+i;
    unsigned total=blocks(size);
    unsigned first=dest?0:(unsigned)((at>old->size?old->size:at)/B);
    unsigned end=dest?total:blocks((unsigned)(at+n));
    if(size<old->size)first=end=total;
    if(end>total||first>end)return IFS_FS_INVALID;
    unsigned count=end-first,start=dest?dest:count?choose(before,NULL,count):0;
    if(count&&!vacant(before,NULL,start,count))return IFS_FS_NO_SPACE;
    State *s=clone_state(v);if(!s)return IFS_FS_NO_MEMORY;
    File *f=s->file+i;f->size=size;f->count=0;
    if(!dest)f->stamp=now(v);
    int rc=resize_records(v,f,total);
    if(!rc)rc=subrange(old,f,0,first);
    if(!rc)rc=add_run(f,start,count);
    if(!rc&&total>end)rc=subrange(old,f,end,total);
    uint8_t *page=reserve(v,B);if(!page){discard(v,s);return IFS_FS_NO_MEMORY;}
    for(unsigned j=0;!rc&&j<count;j++){
        unsigned logical=first+j,lo=logical*B,hi=lo+B;
        if(lo<old->size&&(lo<at||hi>at+n)){
            unsigned b=ptr_at(old,logical);
            if(!b){rc=IFS_FS_CORRUPT;break;}
            rc=disk_block(v,old,logical,page);if(rc)break;
            if(hi>old->size)zero_bytes(page+(old->size-lo),hi-old->size);
        }else zero_bytes(page,B);
        if(n&&lo<at+n&&hi>at){
            uint64_t a=lo>at?lo:at,z=hi<at+n?hi:at+n;
            memcpy(page+(a-lo),src+(a-at),(unsigned)(z-a));
        }
        f->tag[logical].txg=before->txg+1;sum_record(page,f->tag[logical].sum);
        rc=page_io(v,(uint64_t)(start+j)*B,page,B,0);
    }
    release(v,page);
    if(rc){discard(v,s);return rc;}
    return submit(v,s);
}
enum { BATCH=2u<<20 };
static int drain(Volume *v)
{
    if(!v->buffered)return 0;
    if(v->dirty)return IFS_FS_BUSY;
    const State *s=v->state;
    unsigned at=s->file[v->file_id].size;
    int rc=replace(v,v->file_id,at,v->cache,v->buffered,0,at+v->buffered);
    if(!rc||v->dirty)v->buffered=0;
    return rc;
}
static int change_data(Volume *v,const char *path,uint64_t at,const void *src,unsigned n,int resize)
{
    int rc=writable(v);if(rc)return rc;
    if(!src&&n)return IFS_FS_INVALID;
    State *s=v->state;unsigned len;
    uint64_t limit=(uint64_t)(s->end-FIRST)*B;
    if(at>limit||n>limit-at)return IFS_FS_NO_SPACE;
    int i=lookup(s,path,&len);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    File *f=s->file+i;
    if(v->buffered&&(resize||v->file_id!=(unsigned)i||at!=f->size+v->buffered||
                    n>BATCH-v->buffered||n%B)){
        rc=drain(v);if(rc)return rc;
    }
    if((!resize&&!n)||(resize&&at==f->size))return 0;
    if(!resize&&at==f->size+v->buffered&&!(at%B)&&!(n%B)&&n<=BATCH){
        if(!v->cache)v->cache=reserve(v,BATCH);
        if(!v->cache)return IFS_FS_NO_MEMORY;
        memcpy(v->cache+v->buffered,src,n);v->buffered+=n;v->file_id=(unsigned)i;
        return 0;
    }
    unsigned size=resize||at+n>f->size?(unsigned)(at+n):f->size;
    return replace(v,(unsigned)i,at,src,n,0,size);
}
static int sync_impl(Volume *v)
{
    if(v->h->capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    int rc=drain(v);if(rc)return rc;
    return v->dirty?IFS_FS_BUSY:barrier(v);
}
SESSION_CALL(create_file,(void*h,const char*p,uint32_t type),change_entry(v,p,NULL,type))
SESSION_CALL(rename_file,(void*h,const char*a,const char*b),b?change_entry(v,a,b,IFS_FS_ENTRY_FILE):IFS_FS_INVALID)
SESSION_CALL(remove_file,(void*h,const char*p),remove_impl(v,p))
SESSION_CALL(write_file,(void*h,const char*p,uint64_t a,const void*d,uint32_t n),change_data(v,p,a,d,n,0))
SESSION_CALL(truncate_file,(void*h,const char*p,uint64_t n),change_data(v,p,n,NULL,0,1))
SESSION_CALL(recover_volume,(void*h,uint32_t f,uint64_t*n),recover_impl(v,f,n))
SESSION_CALL(sync_volume,(void*h),sync_impl(v))
