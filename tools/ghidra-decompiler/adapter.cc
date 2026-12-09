// Minimal in-process Ghidra decompiler adapter: <binaryimage> XML in, C out.
// Derived from Ghidra's consolemain.cc / ifacedecomp.cc (Apache-2.0).
#include <sstream>
#include <string>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <cctype>
#include <map>
#include <utility>
#include <vector>
#include "libdecomp.hh"

namespace ghidra {

// One architecture per process; the load image is swapped per binary.
class Engine {
  Architecture *conf;
  DocumentStorage store;
  std::ostringstream log;
  std::map<std::string, std::pair<int, std::vector<int> > > signatures;

public:
  Engine() : conf((Architecture *)0) {}
  ~Engine() { if (conf) delete conf; }

  // The sleigh XML architecture names its base types with sleigh's own
  // spellings (`int4`, `uint8`, `xunknown8`) and the C printer writes them out
  // literally, so the listing is valid pseudocode but not valid C. Renaming the
  // core types does not help: `cacheCoreTypes` keeps whichever type of a given
  // size/meta-type it meets first, so the sleigh ones usually win. Rewrite the
  // finished listing instead, whole identifiers only.
  static std::string toC(const std::string &in) {
    static const char *const pairs[][2] = {
        {"int1", "char"},        {"int2", "short"},
        // 8-byte sleigh types are `long` only on LP64; i386 and ARM32 have a
        // 4-byte `long`, so `long long` is the one that keeps the width.
        {"int4", "int"},         {"int8", "long long"},
        {"uint1", "unsigned char"},   {"uint2", "unsigned short"},
        {"uint4", "unsigned int"},    {"uint8", "unsigned long long"},
        {"xunknown1", "unsigned char"},  {"xunknown2", "unsigned short"},
        {"xunknown4", "unsigned int"},   {"xunknown8", "unsigned long long"},
        {"undefined1", "unsigned char"}, {"undefined2", "unsigned short"},
        {"undefined4", "unsigned int"},  {"undefined8", "unsigned long long"},
        {"undefined", "unsigned char"},
    };
    std::string out;
    out.reserve(in.size() + 64);
    size_t i = 0;
    while (i < in.size()) {
      // A call through a computed address prints as `(*(code *)0xADDR)(...)`;
      // `code` is sleigh's function-pointer type and not a C type at all.
      if (in.compare(i, 8, "(code *)") == 0) {
        out += "(void (*)(void))";
        i += 8;
        continue;
      }
      unsigned char ch = (unsigned char)in[i];
      if (isalnum(ch) || ch == '_') {
        size_t j = i;
        while (j < in.size() && (isalnum((unsigned char)in[j]) || in[j] == '_')) ++j;
        std::string word = in.substr(i, j - i);
        bool replaced = false;
        for (size_t k = 0; k < sizeof(pairs) / sizeof(pairs[0]); ++k) {
          if (word == pairs[k][0]) {
            out += pairs[k][1];
            replaced = true;
            break;
          }
        }
        if (!replaced) out += word;
        i = j;
        continue;
      }
      out += in[i];
      ++i;
    }
    return out;
  }

  bool load(const std::string &xmlpath) {
    if (conf) { delete conf; conf = (Architecture *)0; }
    try {
      ArchitectureCapability *capa = ArchitectureCapability::findCapability(xmlpath);
      if (capa == (ArchitectureCapability *)0) return false;
      conf = capa->buildArchitecture(xmlpath, "default", &log);
      conf->init(store);
      // libdecomp aborts a function after four undecodable bytes. Real ARM/Thumb
      // code carries literal pools and straddling data, so the flow hits bad
      // bytes and the whole listing is lost. Raise the limit so Ghidra emits an
      // artificial halt there instead and the decoded body survives.
      conf->max_baddata = 2000;
      if (capa->getName() == "xml") conf->readLoaderSymbols();
      return true;
    } catch (std::exception &e) {
      log << "load: " << e.what() << "\n";
      conf = (Architecture *)0;
      return false;
    }
  }

  // The loader carries no datatypes, so a signature the caller knows can only
  // arrive as kinds, never as a C declaration: parsing C needs a populated
  // type factory an XML image does not have. Kinds are 0 = void *, 1 = int
  // (4 bytes), 2 = long (8 bytes). A signature is applied twice: by name when
  // it arrives, so calls that resolve the callee early already see it, and
  // again on the Funcdata the decompile creates, because addFunction rebuilds
  // that object and would drop a prototype set earlier.
  void setSignature(const std::string &name, int ret, const std::vector<int> &kinds) {
    signatures[name] = std::make_pair(ret, kinds);
    if (!conf) return;
    try {
      PrototypePieces pieces;
      buildPieces(name, ret, kinds, pieces);
      conf->setPrototype(pieces);
    } catch (LowlevelError &e) {
      // Import absent from this image: the decompile path still applies it.
      (void)e;
    } catch (std::exception &e) {
      (void)e;
    }
  }

  void buildPieces(const std::string &name, int ret, const std::vector<int> &kinds,
                   PrototypePieces &pieces) {
    TypeFactory *types = conf->types;
    // Pointer and `long` widths belong to the image's architecture, not the
    // host: an 8-byte void * on a 32-bit ARM image makes every argument a
    // 64-bit value (CONCAT44, `>> 0x20`, unaff registers) and the body unreadable.
    int4 psz = types->getSizeOfPointer();
    if (psz != 4 && psz != 8) psz = 8;
    pieces.name = name;
    pieces.model = conf->defaultfp;
    pieces.firstVarArgSlot = -1;
    switch (ret) {
    case 1: pieces.outtype = types->getBase(4, TYPE_INT); break;
    case 2: pieces.outtype = types->getBase(psz, TYPE_INT); break;
    default: pieces.outtype = types->getTypeVoid(); break;
    }
    for (size_t i = 0; i < kinds.size(); ++i) {
      Datatype *t;
      switch (kinds[i]) {
      case 1: t = types->getBase(4, TYPE_INT); break;
      case 2: t = types->getBase(psz, TYPE_INT); break;
      default: t = types->getTypePointer(psz, types->getTypeVoid(), psz); break;
      }
      pieces.intypes.push_back(t);
      pieces.innames.push_back("p" + std::to_string(i + 1));
    }
  }

  bool applySignature(Funcdata *fd, const std::string &name) {
    std::map<std::string, std::pair<int, std::vector<int> > >::iterator it = signatures.find(name);
    if (it == signatures.end()) return false;
    PrototypePieces pieces;
    buildPieces(name, it->second.first, it->second.second, pieces);
    fd->getFuncProto().setPieces(pieces);
    return true;
  }

  /// Set a context register (ARM32's `TMode`) over `[lo, hi)`.
  void setContext(const std::string &name, long long value, uintb lo, uintb hi) {
    if (conf == (Architecture *)0 || conf->context == (ContextDatabase *)0) return;
    Address first(conf->getDefaultCodeSpace(), lo);
    Address last(conf->getDefaultCodeSpace(), hi);
    conf->context->setVariableRegion(name, first, last, (uintm)value);
  }

  void note(const std::string &text) { log << text << "\n"; }

  bool decompile(uintb addr, const std::string &name, std::string &out) {
    if (!conf) return false;
    try {
      Address a(conf->getDefaultCodeSpace(), addr);
      std::string basename;
      Scope *scope = conf->symboltab->findCreateScopeFromSymbolName(name, basename, (Scope *)0);
      Funcdata *fd = scope->addFunction(a, name)->getFunction();
      if (fd->hasNoCode()) { out = "/* no code */"; return false; }
      applySignature(fd, name);
      Action *act = conf->allacts.getCurrent();
      act->reset(*fd);
      int4 res = act->perform(*fd);
      if (res < 0) { out = "/* decompile interrupted */"; return false; }
      std::ostringstream os;
      conf->print->setOutputStream(&os);
      conf->print->docFunction(fd);
      out = toC(os.str());
      return true;
    } catch (LowlevelError &e) {
      out = std::string("/* error: ") + e.explain + " */";
      return false;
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
// <exports.map> lists exactly these names; the Android build compiles with
// -fvisibility=hidden, so the attribute is what keeps them exported.
#define GHIDRA_EXPORT extern "C" __attribute__((visibility("default")))

GHIDRA_EXPORT int ghidra_open(const char *home, const char *xmlpath) {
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

GHIDRA_EXPORT char *ghidra_decompile_addr(unsigned long long addr, const char *name) {
  try {
    if (!engine) return dupstr("/* no architecture */");
    std::string out;
    engine->decompile((ghidra::uintb)addr, std::string(name), out);
    return dupstr(out);
  } catch (...) {
    return dupstr("/* error: decompiler threw */");
  }
}

GHIDRA_EXPORT int ghidra_set_signature(const char *name, int ret, const int *params, int nparams) {
  try {
    if (!engine) return -1;
    std::vector<int> kinds;
    for (int i = 0; i < nparams; ++i) kinds.push_back(params[i]);
    engine->setSignature(std::string(name), ret, kinds);
    return 0;
  } catch (...) {
    if (engine) engine->note("signature: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT int ghidra_set_context(const char *name, long long value,
                                     unsigned long long lo, unsigned long long hi) {
  try {
    if (!engine) return -1;
    engine->setContext(std::string(name), value, lo, hi);
    return 0;
  } catch (...) {
    if (engine) engine->note("context: unknown exception");
    return -1;
  }
}

GHIDRA_EXPORT const char *ghidra_last_error(void) {
  static std::string s;
  s = engine ? engine->logText() : "/* no engine */";
  return s.c_str();
}

GHIDRA_EXPORT void ghidra_close(void) {
  try {
    delete engine;
    if (started) ghidra::shutdownDecompilerLibrary();
  } catch (...) {
  }
  engine = 0;
  started = false;
}
