#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chat-llm.h"

int main(void)
{
    const char *key = getenv("KEY");
    const char *disabled = getenv("CHATAFL_NO_LLM");
    if (!key || !*key || (disabled && *disabled && strcmp(disabled, "0") != 0)) {
        fputs("[ChatAFL LLM preflight] required environment is missing\n", stderr);
        return EXIT_FAILURE;
    }

    char messages[] = "[{\"role\":\"user\",\"content\":\"Reply OK.\"}]";
    char *answer = chat_with_llm(messages, "codex-auto-review", 1, 0.1f);
    int ok = answer && *answer;
    free(answer);
    puts(ok ? "[ChatAFL LLM preflight] PASS" : "[ChatAFL LLM preflight] FAIL");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
