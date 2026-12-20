#include <stdio.h>
#include <stdlib.h>
#include "types.h"
#include "aflnet.h"
#include "alloc-inl.h"
int main(int argc, char **argv) {
  if (argc != 3) return 2;
  FILE *f=fopen(argv[1],"rb"); if(!f) return 3;
  fseek(f,0,SEEK_END); long n=ftell(f); rewind(f);
  unsigned char *buf=malloc((size_t)n); if(!buf || fread(buf,1,(size_t)n,f)!=(size_t)n) return 4; fclose(f);
  unsigned int count=0;
  region_t *r=argv[2][0]=='r' ? extract_requests_rtsp(buf,(unsigned int)n,&count) : argv[2][0]=='s' ? extract_requests_smtp(buf,(unsigned int)n,&count) : extract_requests_ftp(buf,(unsigned int)n,&count);
  printf("regions %u\n",count);
  for(unsigned int i=0;i<count;i++) {
    unsigned int len=r[i].end_byte-r[i].start_byte+1;
    printf("%u %u ",i,len);
    for(unsigned int j=r[i].start_byte;j<=r[i].end_byte && j<r[i].start_byte+60;j++) {unsigned char c=buf[j]; putchar(c=='\r'||c=='\n'?' ':c);}
    putchar('\n');
  }
  free(buf); ck_free(r);return 0;
}
