// Minimal in-process Ghidra decompiler adapter: <binaryimage> XML in, C out.
// Derived from Ghidra's consolemain.cc / ifacedecomp.cc (Apache-2.0).
#include <sstream>
#include <string>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include "libdecomp.hh"

namespace ghidra {

// One architecture per process; the load image is swapped per binary.
class Engine {
  Architecture *conf;
  DocumentStorage store;
  std::ostringstream log;

public:
  Engine() : conf((Architecture *)0) {}
  ~Engine() { if (conf) delete conf; }

  bool load(const std::string &xmlpath) {
    if (conf) { delete conf; conf = (Architecture *)0; }
    try {
      ArchitectureCapability *capa = ArchitectureCapability::findCapability(xmlpath);
      if (capa == (ArchitectureCapability *)0) return false;
      conf = capa->buildArchitecture(xmlpath, "default", &log);
      conf->init(store);
      if (capa->getName() == "xml") conf->readLoaderSymbols();
      return true;
    } catch (std::exception &e) {
      log << "load: " << e.what() << "\n";
      conf = (Architecture *)0;
      return false;
    }
  }

  bool decompile(uintb addr, const std::string &name, std::string &out) {
    if (!conf) return false;
    try {
      Address a(conf->getDefaultCodeSpace(), addr);
      std::string basename;
      Scope *scope = conf->symboltab->findCreateScopeFromSymbolName(name, basename, (Scope *)0);
      Funcdata *fd = scope->addFunction(a, name)->getFunction();
      if (fd->hasNoCode()) { out = "/* no code */"; return false; }
      Action *act = conf->allacts.getCurrent();
      act->reset(*fd);
      int4 res = act->perform(*fd);
      if (res < 0) { out = "/* decompile interrupted */"; return false; }
      std::ostringstream os;
      conf->print->setOutputStream(&os);
      conf->print->docFunction(fd);
      out = os.str();
      return true;
    } catch (std::exception &e) {
      out = std::string("/* error: ") + e.what() + " */";
      return false;
    }
  }

  std::string logText() const { return log.str(); }
};

} // namespace ghidra

static ghidra::Engine *engine = 0;
static bool started = false;
// A throwout of startDecompilerLibrary can leave its globals half-built; retrying
// crashes, so remember the failure and answer -1 from then on.
static bool startFailed = false;

static char *dupstr(const std::string &s) {
  char *r = (char *)malloc(s.size() + 1);
  memcpy(r, s.c_str(), s.size() + 1);
  return r;
}

// C entry points for JNI / tests. Load once, decompile many.
// Nothing may propagate out of these: an escaping C++ exception terminates the
// Android process, so every entry point reports failure through its return.
extern "C" int ghidra_open(const char *home, const char *xmlpath) {
  using namespace ghidra;
  if (startFailed) return -1;
  try {
    if (!started) {
      if (home == 0 || home[0] == 0) home = getenv("SLEIGHHOME");
      startDecompilerLibrary(home ? home : "");
      started = true;
    }
    if (!engine) engine = new Engine();
    // Engine::load never replaces the image it already holds, so a second file
    // would be decompiled against the first one's bytes (the "bad instruction
    // data" output). Start from a fresh engine per image instead.
    delete engine;
    engine = new Engine();
    return engine->load(xmlpath) ? 0 : -1;
  } catch (...) {
    startFailed = true;
    return -1;
  }
}

extern "C" char *ghidra_decompile_addr(unsigned long long addr, const char *name) {
  try {
    if (!engine) return dupstr("/* no architecture */");
    std::string out;
    engine->decompile((ghidra::uintb)addr, std::string(name), out);
    return dupstr(out);
  } catch (...) {
    return dupstr("/* error: decompiler threw */");
  }
}

extern "C" const char *ghidra_last_error(void) {
  static std::string s;
  s = engine ? engine->logText() : "/* no engine */";
  return s.c_str();
}

extern "C" void ghidra_close(void) {
  try {
    delete engine;
    if (started) ghidra::shutdownDecompilerLibrary();
  } catch (...) {
  }
  engine = 0;
  started = false;
}
