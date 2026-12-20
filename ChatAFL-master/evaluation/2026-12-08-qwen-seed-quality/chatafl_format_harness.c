#include <assert.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <json-c/json.h>
#include "chat-llm.h"

int main(int argc, char **argv) {
  if (argc == 2) {
    char *msg = NULL;
    char *prompt = construct_prompt_for_templates(argv[1], &msg);
    puts(prompt);
    free(prompt);
    free(msg);
    return 0;
  }
  char smtp[] = "DATA\r\nbody\r\n.\r\n";
  char empty[] = "";
  assert(strcmp(format_string(smtp), "DATA\r\nbody\r\n.") == 0);
  assert(strcmp(format_string(empty), "") == 0);
  char *cleaned = strip_llm_code_fence(
      "Here are the requests:\n```smtp\nEHLO localhost\nQUIT\n```\nDone.");
  assert(strcmp(cleaned, "EHLO localhost\nQUIT\n") == 0);
  free(cleaned);
  const char *protocols[] = {"FTP", "SMTP", "RTSP"};
  for (int i = 0; i < 3; i++) {
    char *msg = NULL;
    char *prompt = construct_prompt_for_templates((char *)protocols[i], &msg);
    json_object *messages = json_tokener_parse(prompt);
    assert(messages && json_object_is_type(messages, json_type_array));
    const char *user = json_object_get_string(json_object_object_get(
        json_object_array_get_idx(messages, 1), "content"));
    assert(strstr(user, "Output only") != NULL);
    assert(strstr(user, "<<VALUE>>") != NULL);
    if (i == 0) assert(strstr(user, "USER:") != NULL);
    if (i == 1) assert(strstr(user, "EHLO:") != NULL);
    if (i == 2) assert(strstr(user, "DESCRIBE:") != NULL);
    char *remaining = construct_prompt_for_remaining_templates(
        (char *)protocols[i], msg, "USER: [\"USER <<VALUE>>\\r\\n\"]");
    json_object *followup = json_tokener_parse(remaining);
    assert(followup && json_object_is_type(followup, json_type_array));
    assert(json_object_array_length(followup) == 4);
    json_object_put(followup);
    free(remaining);
    json_object_put(messages);
    free(prompt);
    free(msg);
  }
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
