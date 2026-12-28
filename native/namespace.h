/* SPDX-License-Identifier: GPL-3.0-or-later */
static int describe(Volume *v,const char *path,unsigned list,unsigned index,IfsFsEntryV2 *out)
{
    if(!out||out->structure_bytes<sizeof(*out)||!out->name||!path||path[0]!='/')
        return IFS_FS_INVALID;
    int rc=drain(v);if(rc)return rc;
    if(v->reader)return zfs_reader_entry(v->reader,path,list,index,out);
    State *s=v->state;const File *f=NULL;
    if(list){
        if(path[1])return IFS_FS_NOT_FOUND;
        for(unsigned i=0;i<FILES;i++){
            if(!s->file[i].len)continue;
            if(!index){f=s->file+i;break;}
            index--;
        }
        if(!f)return IFS_FS_END;
    }else if(path[1]){
        unsigned len;int i=lookup(s,path,&len);
        if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
        f=s->file+i;
    }
    unsigned len=f?f->len:1;
    if(out->name_capacity<=len)return IFS_FS_NO_SPACE;
    memcpy(out->name,f?f->name:"/",len+1);out->name_bytes=len;
    out->type=f?IFS_FS_ENTRY_FILE:IFS_FS_ENTRY_DIRECTORY;
    out->size_bytes=f?f->size:0;out->attributes=0;return 0;
}
static int read_impl(Volume *v,const char *path,uint64_t at,void *dst,unsigned n)
{
    if(!dst&&n)return IFS_FS_INVALID;
    int rc=drain(v);if(rc)return rc;
    if(v->reader)return zfs_reader_read(v->reader,path,at,dst,n);
    unsigned len;int i=lookup(v->state,path,&len);
    if(i<0)return i==-2?IFS_FS_INVALID:IFS_FS_NOT_FOUND;
    const File *f=v->state->file+i;
    if(at>f->size||n>f->size-at)return IFS_FS_INVALID;
    if(!n)return 0;
    uint8_t *page=reserve(v,B),*out=dst;if(!page)return IFS_FS_NO_MEMORY;
    while(n){
        rc=disk_block(v,f,(unsigned)(at/B),page);if(rc)break;
        unsigned offset=(unsigned)(at%B),part=B-offset;
        if(part>n)part=n;
        memcpy(out,page+offset,part);at+=part;out+=part;n-=part;
    }
    release(v,page);return rc;
}
SESSION_CALL(mounted_stat,(void*h,const char*p,IfsFsEntryV2*e),describe(v,p,0,0,e))
SESSION_CALL(mounted_directory_entry,(void*h,const char*p,uint32_t i,IfsFsEntryV2*e),describe(v,p,1,i,e))
SESSION_CALL(mounted_read,(void*h,const char*p,uint64_t a,void*d,uint32_t n),read_impl(v,p,a,d,n))
