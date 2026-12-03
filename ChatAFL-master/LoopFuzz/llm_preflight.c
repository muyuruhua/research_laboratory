#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "chat-llm.h"

/* Exercise the campaign's real client without printing credentials or answers. */
int main(void)
{
    const char *disabled = getenv("CHATAFL_NO_LLM");
    if (disabled && *disabled && strcmp(disabled, "0") != 0) {
        puts("[LLM preflight] SKIP (CHATAFL_NO_LLM)");
        return EXIT_SUCCESS;
    }

    const char *parent = getenv("CHATAFL_LLM_PREFLIGHT_DIR");
    if (!parent || !*parent) parent = getenv("TMPDIR");
    if (!parent || !*parent) parent = "/tmp";
    char directory[4096], calls_path[4096], reservations_path[4352];
    int length = snprintf(directory, sizeof(directory), "%s/llm-preflight.XXXXXX", parent);
    if (length < 0 || length >= (int)sizeof(directory) || !mkdtemp(directory)) {
        fputs("[LLM preflight] cannot create isolated call ledger\n", stderr);
        return EXIT_FAILURE;
    }
    length = snprintf(calls_path, sizeof(calls_path), "%s/llm-calls.jsonl", directory);
    if (length < 0 || length >= (int)sizeof(calls_path) ||
        (length = snprintf(reservations_path, sizeof(reservations_path),
                           "%s.reservations.jsonl", calls_path)) < 0 ||
        length >= (int)sizeof(reservations_path)) {
        rmdir(directory);
        fputs("[LLM preflight] isolated call ledger path is too long\n", stderr);
        return EXIT_FAILURE;
    }
    /* A caller's campaign ledger must never be used by this separate probe. */
    if (unsetenv("CHATAFL_LLM_RESERVATIONS_PATH")) {
        rmdir(directory);
        return EXIT_FAILURE;
    }
    chat_llm_global_init();
    chat_llm_set_calls_log(calls_path);
    const char *key = getenv("KEY");
    const char *endpoint = getenv("CHATAFL_LLM_BASE");
    if (!endpoint || !*endpoint)
        endpoint = "https://www.cctq.ai/v1/chat/completions";
    printf("[LLM preflight] endpoint=%s model=%s key_bytes=%zu max_tokens=%d top_p=%.6g\n",
           endpoint, llm_active_model(), key ? strlen(key) : 0,
           llm_active_max_tokens(), llm_active_top_p());
    fflush(stdout);

    char messages[] = "[{\"role\":\"user\",\"content\":\"Reply OK.\"}]";
    char *answer = chat_with_llm(messages, (char *)llm_active_model(), 1, 0.7f);
    int result = answer ? EXIT_SUCCESS : EXIT_FAILURE;
    puts(answer ? "[LLM preflight] PASS" : "[LLM preflight] FAIL");
    free(answer);
    chat_llm_global_cleanup();
    unlink(calls_path);
    unlink(reservations_path);
    rmdir(directory);
    return result;
}
