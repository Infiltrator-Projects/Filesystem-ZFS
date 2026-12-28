/* SPDX-License-Identifier: GPL-3.0-or-later */
static int build_bp(const File *f,unsigned i,uint8_t *bp)
{
    unsigned pos=ptr_at(f,i);
    if(pos<FIRST||!f->tag[i].txg)return IFS_FS_CORRUPT;
    memset(bp,0,128);le64(bp,B/512);le64(bp+8,((uint64_t)pos*B-START)/512);
    le64(bp+48,127u|(127u<<16)|(UINT64_C(2)<<32)|(UINT64_C(7)<<40)|
         (UINT64_C(19)<<48)|(UINT64_C(1)<<63));
    le64(bp+80,f->tag[i].txg);le64(bp+88,1);
    for(unsigned j=0;j<4;j++)le64(bp+96+j*8,f->tag[i].sum[j]);
    return 0;
}
static int indirect(Txn *p,const uint8_t *page,unsigned level,unsigned fill,uint8_t *out)
{
    int rc=put_block(p,page,INDIRECT,19,2,out);if(rc)return rc;
    out[55]|=(uint8_t)level;le64(out+88,fill);return 0;
}
/* Emit children before parents so old single and double indirect
 * trees retain their original layout. */
static int emit_pointer(Txn *p,const File *f,unsigned level,unsigned first,
                        unsigned n,uint8_t *out)
{
    if(!level)return n==1?build_bp(f,first,out):IFS_FS_CORRUPT;
    unsigned span=child_span(level);
    if(n>span*FAN)return IFS_FS_NO_SPACE;
    uint8_t page[INDIRECT]={0};
    for(unsigned j=0;j<n;j+=span){
        unsigned take=n-j<span?n-j:span;
        int rc=emit_pointer(p,f,level-1,first+j,take,page+(j/span)*128);
        if(rc)return rc;
    }
    return indirect(p,page,level,n,out);
}
static int file_node(Txn *p,const File *f,uint8_t *dn,const uint8_t *acl)
{
    uint8_t bp[128]={0};unsigned count=blocks(f->size),base=p->used;
    unsigned levels=1+level_for(count);
    if(count>f->capacity||f->count>count||!legal(f->name,f->len))return IFS_FS_CORRUPT;
    if(count){
        int rc=emit_pointer(p,f,levels-1,0,count,bp);if(rc)return rc;
    }
    dnode(dn,19,17,264,B,count?bp:NULL);
    dn[2]=(uint8_t)levels;le64(dn+16,count?count-1:0);
    le64(dn+24,(uint64_t)count*B+(p->used-base));
    uint8_t *z=dn+192;
    for(unsigned j=0;j<4;j++)le64(z+16*j,f->stamp);
    le64(z+64,f->generation);le64(z+72,0100644);le64(z+80,f->size);
    le64(z+88,3);le64(z+96,1);
    memcpy(z+184,acl,44);
    for(unsigned j=0;j<3;j++)le32(z+196+12*j,j?0x120089:0x1f019f);
    return 0;
}
static int maps(Txn *p,const State *s,uint8_t *mos,uint64_t *total)
{
    const unsigned shift=shift_for(s->asize),slabs=(unsigned)(s->asize>>shift);
    unsigned records=(1u<<shift)/B,nmaps=1;
    uint8_t used[8192]={0},touched[16]={1},bp[128],array[BLK]={0};
    if(!slabs||slabs>16||s->end!=usable(s->asize))return IFS_FS_CORRUPT;
    uint64_t data=0;
    for(unsigned i=0;i<FILES;i++){
        const File *f=s->file+i;
        unsigned count=0;
        for(unsigned j=0;j<f->count;j++){
            unsigned at=f->run[j].at,n=f->run[j].n;
            if(at<FIRST||at>=s->end||!n||n>s->end-at)return IFS_FS_CORRUPT;
            for(unsigned k=0;k<n;k++){
                unsigned b=at+k-START/B,slab=b/records;
                if(slab>=slabs||used[b/8]&(1u<<(b%8)))return IFS_FS_CORRUPT;
                used[b/8]|=(uint8_t)(1u<<(b%8));
                if(!touched[slab]){touched[slab]=1;nmaps++;}
            }
            count+=n;
        }
        if(count!=blocks(f->size))return IFS_FS_CORRUPT;
        data+=(uint64_t)count*B;
    }
    unsigned final=p->used+2*BLK*(1+nmaps)+2*MOS_TABLE+3*BLK;
    if(final>PLAN)return IFS_FS_NO_SPACE;
    *total=final+data;
    for(unsigned i=0;i<slabs;i++){
        if(!touched[i])continue;
        unsigned id=i?15+i:14;
        uint8_t raw[BLK]={0};unsigned at=0,bytes=0;
        le64(array+8*i,id);
        if(!i){
            le64(raw,((uint64_t)(p->base/BLK)<<16)|(final/BLK-1u));
            at=8;bytes=final;
        }
        for(unsigned j=0;j<records;){
            unsigned b=i*records+j;
            if(!(used[b/8]&(1u<<(b%8)))){j++;continue;}
            unsigned first=j;
            do{j++;b++;}while(j<records&&j-first<2048&&(used[b/8]&(1u<<(b%8))));
            unsigned n=(j-first)*(B/BLK);
            if(at>BLK-8)return IFS_FS_NO_SPACE;
            le64(raw+at,((uint64_t)first*(B/BLK)<<16)|(n-1u));at+=8;bytes+=n*BLK;
        }
        int rc=put_block(p,raw,BLK,8,2,bp);if(rc)return rc;
        uint8_t *dn=mos+512*id;
        dnode(dn,8,7,24,BLK,bp);dn[3]=3;
        le64(dn+448,id);le64(dn+456,at);le64(dn+464,bytes);
    }
    int rc=put_block(p,array,BLK,2,2,bp);if(rc)return rc;
    dnode(mos+512*13,2,0,0,BLK,bp);return 0;
}
