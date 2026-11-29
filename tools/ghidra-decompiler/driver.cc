// Host driver: load one XML, decompile each <addr> <name> pair from argv[3..],
// print the C for the first, and time the whole batch.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <string>
#include <vector>

extern "C" int ghidra_open(const char *home, const char *xmlpath);
extern "C" char *ghidra_decompile_addr(unsigned long long addr, const char *name);
extern "C" const char *ghidra_last_error(void);

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: %s xml addr:name [addr:name...]\n", argv[0]); return 2; }
  if (ghidra_open(0, argv[1]) != 0) { fprintf(stderr, "open failed: %s\n", ghidra_last_error()); return 1; }
  auto t0 = std::chrono::steady_clock::now();
  size_t total = 0;
  for (int i = 2; i < argc; i++) {
    char *sep = strchr(argv[i], ':');
    if (!sep) { fprintf(stderr, "bad arg %s\n", argv[i]); return 2; }
    *sep = 0;
    unsigned long long addr = strtoull(argv[i], 0, 0);
    char *c = ghidra_decompile_addr(addr, sep + 1);
    total += strlen(c);
    if (i == 2) printf("%s\n", c);
    free(c);
  }
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  int n = argc - 2;
  fprintf(stderr, "FUNCS=%d MS=%lld PER_FUNC_MS=%.2f BYTES=%zu\n", n, (long long)ms,
          n ? (double)ms / n : 0.0, total);
  return 0;
}
