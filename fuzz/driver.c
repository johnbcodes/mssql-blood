/* Hands control to libFuzzer, which calls back into Blood for every input. */
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int32_t fuzz_input(uint32_t target, const uint8_t *data, size_t len);

/* Missing from an ordinary build; run.sh links it in. Apple's linker insists on finding even weak
   symbols, so there run.sh says when it will. */
#if defined(__APPLE__) && !defined(WITH_LIBFUZZER)
static int (*const LLVMFuzzerRunDriver)(int *, char ***, int (*)(const uint8_t *, size_t)) = NULL;
#else
__attribute__((weak)) int LLVMFuzzerRunDriver(int *argc, char ***argv, int (*one)(const uint8_t *, size_t));
#endif

static uint32_t chosen;

static int one(const uint8_t *data, size_t len) { return fuzz_input(chosen, data, len); }

/* Blood ends a failed check with _exit, which libFuzzer does not notice, so it would lose the input
   that caused it. run.sh links with --wrap=_exit, or on macOS renames the calls, to get here instead. */
__attribute__((noreturn)) void __wrap__exit(int code) {
    (void)code;
    abort();
}

/* `args` holds the program's arguments, each ending in a zero byte. Returns -1 without libFuzzer. */
int32_t fuzz_drive(uint32_t target, const uint8_t *args, size_t len) {
    static const int signals[] = {SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGSEGV, SIGTRAP};
    int argc = 0;
    char *text, **argv;
    if (!LLVMFuzzerRunDriver) return -1;
    text = malloc(len + 1);
    argv = calloc(len + 1, sizeof *argv);
    if (!text || !argv) return -1;
    memcpy(text, args, len);
    text[len] = 0;
    for (size_t at = 0; at < len; at += strlen(text + at) + 1) argv[argc++] = text + at;
    /* libFuzzer leaves handlers alone that someone else installed, and Blood's end the program. */
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++) signal(signals[i], SIG_DFL);
    chosen = target;
    return LLVMFuzzerRunDriver(&argc, &argv, one);
}
