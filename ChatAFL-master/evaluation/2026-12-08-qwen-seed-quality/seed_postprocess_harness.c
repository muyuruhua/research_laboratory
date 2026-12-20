#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "chat-llm.h"
int main(int argc, char **argv) {
  if (argc != 4) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 3;
  fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
  char *raw = calloc((size_t)n + 1, 1);
  if (!raw || fread(raw, 1, (size_t)n, f) != (size_t)n) return 4;
  fclose(f);
  char *clean = clean_llm_response(raw, argv[2]);
  if (!clean) return 5;
  char *unescaped = unescape_string(clean);
  if (!unescaped) return 6;
  format_string(unescaped);
  char *formatted = format_request_message(unescaped);
  if (!formatted) return 7;
  write_new_seeds(argv[3], formatted);
  free(raw); free(clean); free(formatted);
  return 0;
}
