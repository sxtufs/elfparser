// Host driver: load one XML, decompile each <addr> <name> pair from argv[3..],
// print the C for the first, and time the whole batch.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <string>
#include <vector>

extern "C" int ghidra_open(const char *home, const char *xmlpath);
extern "C" int ghidra_set_signature(const char *name, int ret, const int *params, int nparams);
extern "C" char *ghidra_decompile_addr(unsigned long long addr, const char *name);
extern "C" const char *ghidra_last_error(void);

// --sig name:ret:kinds — kinds are comma separated, 0 = void *, 1 = int, 2 = long.
static bool applySig(const char *spec) {
  std::string s(spec), name, kinds;
  size_t a = s.find(':'), b = s.find(':', a == std::string::npos ? 0 : a + 1);
  if (a == std::string::npos || b == std::string::npos) return false;
  name = s.substr(0, a);
  int ret = atoi(s.substr(a + 1, b - a - 1).c_str());
  kinds = s.substr(b + 1);
  std::vector<int> params;
  size_t pos = 0;
  while (pos < kinds.size()) {
    size_t comma = kinds.find(',', pos);
    std::string piece = kinds.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
    if (!piece.empty()) params.push_back(atoi(piece.c_str()));
    if (comma == std::string::npos) break;
    pos = comma + 1;
  }
  return ghidra_set_signature(name.c_str(), ret, params.data(), (int)params.size()) == 0;
}

int main(int argc, char **argv) {
  int argi = 1;
  const char *sig = 0;
  if (argc > 3 && strcmp(argv[1], "--sig") == 0) { sig = argv[2]; argi = 3; }
  if (argc - argi < 2) { fprintf(stderr, "usage: %s [--sig name:ret:kinds] xml addr:name [addr:name...]\n", argv[0]); return 2; }
  if (ghidra_open(0, argv[argi]) != 0) { fprintf(stderr, "open failed: %s\n", ghidra_last_error()); return 1; }
  if (sig && !applySig(sig)) {
    fprintf(stderr, "signature rejected: %s\n", ghidra_last_error());
    return 1;
  }
  auto t0 = std::chrono::steady_clock::now();
  size_t total = 0;
  for (int i = argi + 1; i < argc; i++) {
    char *sep = strchr(argv[i], ':');
    if (!sep) { fprintf(stderr, "bad arg %s\n", argv[i]); return 2; }
    *sep = 0;
    unsigned long long addr = strtoull(argv[i], 0, 0);
    char *c = ghidra_decompile_addr(addr, sep + 1);
    total += strlen(c);
    if (i == argi + 1) printf("%s\n", c);
    free(c);
  }
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - t0).count();
  int n = argc - argi - 1;
  fprintf(stderr, "FUNCS=%d MS=%lld PER_FUNC_MS=%.2f BYTES=%zu\n", n, (long long)ms,
          n ? (double)ms / n : 0.0, total);
  return 0;
}
