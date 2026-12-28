/* SPDX-License-Identifier: GPL-3.0-or-later
 * One legacy little-endian leaf, 4 KiB ashift blocks and 64 KiB ZPL
 * records. The legacy dnode carries its znode in the 264-byte bonus.
 * Field references: OpenZFS 2.2.6 zfs_sa.h, dnode.h, spa.h, space_map.h.
 */
enum { B=65536,FILES=20,NAME_LIMIT=49,RUNS=64,MAX_DATA=1024,
       FIRST=(START+2*PLAN)/B, INDIRECT=16384, FAN=128 };
typedef struct {unsigned at,n;} Run;
typedef struct {uint64_t txg,sum[4];} Tag;
typedef struct {
    char name[NAME_LIMIT+1];
    unsigned len,size,count;
    uint64_t stamp,generation;
    Run run[RUNS];Tag tag[MAX_DATA];
} File;
typedef struct {
    uint64_t pool,leaf,asize,created,fsid,guid,txg;
    char name[64];unsigned end,free;
    File file[FILES];
} State;
static unsigned blocks(unsigned bytes){return (bytes+B-1)/B;}
static unsigned shift_for(uint64_t asize)
{
    unsigned shift=24;
    while((asize>>shift)>16)shift++;
    return shift;
}
static unsigned usable(uint64_t asize)
{
    unsigned shift=shift_for(asize);
    return (unsigned)((START+((asize>>shift)<<shift))/B);
}
static int legal(const char *name,unsigned n)
{
    if(!n||n>NAME_LIMIT||(n==1&&name[0]=='.')||
       (n==2&&name[0]=='.'&&name[1]=='.'))return 0;
    for(unsigned j=0;j<n;j++)if(name[j]<32||name[j]>126||name[j]=='/')return 0;
    return 1;
}
static unsigned ptr_at(const File *f,unsigned k)
{
    for(unsigned j=0;j<f->count;j++){
        if(k<f->run[j].n)return f->run[j].at+k;
        k-=f->run[j].n;
    }
    return 0;
}

static inline void sum_record(const uint8_t *p,uint64_t *sum)
{
    uint64_t a=0,b=0,c=0,d=0;
    for(unsigned j=0;j<B;j+=4){a+=infiltratr_load_le32(p+j);b+=a;c+=b;d+=c;}
    sum[0]=a;sum[1]=b;sum[2]=c;sum[3]=d;
}
