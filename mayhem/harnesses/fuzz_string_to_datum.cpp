// Fuzz StringToDatum(): the string -> typed value conversion used for every CSV/COPY field,
// SQL literal cast and foreign-table value (Shared/Datum.cpp, Shared/DateTimeParser.cpp).
// Byte 0 picks the column type, bytes 1-2 its dimension/scale; the rest is the string.
// SQLTypeInfo invariants (decimal scale <= precision <= 18, time precision in {0,3,6,9}) are
// the catalog's own column-definition constraints, so only valid column types are built.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string_view>
#include "Shared/sqltypes.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 3) return -1;
  static const SQLTypes types[] = {kBOOLEAN, kNUMERIC, kDECIMAL, kBIGINT, kINT, kSMALLINT,
                                   kTINYINT, kFLOAT, kDOUBLE, kTIME, kTIMESTAMP, kDATE};
  SQLTypes t = types[d[0] % 12];
  int dim = 0, scale = 0;
  if (t == kTIME || t == kTIMESTAMP || t == kDATE) {
    dim = (d[1] % 4) * 3;
  } else if (t == kNUMERIC || t == kDECIMAL) {
    dim = 1 + d[1] % 18;
    scale = d[2] % (dim + 1);
  }
  SQLTypeInfo ti(t, dim, scale, false);
  try {
    StringToDatum(std::string_view(reinterpret_cast<const char*>(d) + 3, n - 3), ti);
  } catch (const std::exception&) {
  }
  return 0;
}
