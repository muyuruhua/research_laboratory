#include <assert.h>
#include <string.h>
#include "chat-llm.h"

int main(void) {
  char templates[] =
      "MAIL: [\"MAIL FROM:<<<VALUE>>>\\r\\n\"]\n"
      "HELO: [\"HELO <<VALUE>>\\r\\n\"]\n";
  klist_t(gram) *parsed = kl_init(gram);
  extract_message_grammars(templates, parsed);
  int count = 0;
  for (kliter_t(gram) *it = kl_begin(parsed); it != kl_end(parsed); it = kl_next(it)) {
    const char *value = json_object_get_string(json_object_array_get_idx(kl_val(it), 0));
    assert(strstr(value, "<<<") == NULL);
    count++;
  }
  assert(count == 1);
  kl_destroy_gram(parsed);
  return 0;
}
