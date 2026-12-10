// Fuzz the SQL LIKE / ILIKE / REGEXP runtime matchers (Utils/StringLike.cpp, Utils/Regexp.cpp).
// Byte 0 is the escape char; the rest is "<string>\0<pattern>". ILIKE expects an already
// lowercased pattern (the engine lowercases it before calling, see StringLike.cpp), so it gets one.
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include "Utils/Regexp.h"
#include "Utils/StringLike.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 1) return -1;
  const char esc = static_cast<char>(d[0]);
  std::string rest(reinterpret_cast<const char*>(d) + 1, n - 1);
  size_t sep = rest.find('\0');
  std::string str = sep == std::string::npos ? rest : rest.substr(0, sep);
  std::string pat = sep == std::string::npos ? std::string() : rest.substr(sep + 1);
  std::string lpat = pat;
  for (auto& c : lpat) c = std::tolower(static_cast<unsigned char>(c));
  string_like(str.data(), str.size(), pat.data(), pat.size(), esc);
  string_ilike(str.data(), str.size(), lpat.data(), lpat.size(), esc);
  string_like_simple(str.data(), str.size(), pat.data(), pat.size(), esc);
  try {
    regexp_like(str.data(), str.size(), pat.data(), pat.size(), esc);
  } catch (const std::exception&) {
  }
  return 0;
}
