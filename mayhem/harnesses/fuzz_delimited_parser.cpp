// Fuzz the delimited (CSV) row splitter used by COPY FROM, CSV foreign tables and import
// detection (ImportExport/DelimitedParserUtils.cpp): get_row() over the whole buffer, then
// parse_string_array() on every field (array literals like {1,2,3}).
// Byte 0 picks CopyParams options (quoting, delimiter, empty-line filtering).
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <string>
#include <vector>
#include "ImportExport/CopyParams.h"
#include "ImportExport/DelimitedParserUtils.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 2) return -1;
  import_export::CopyParams cp;
  cp.quoted = d[0] & 1;
  const bool filter_empty = d[0] & 2;
  if (d[0] & 4) cp.delimiter = '|';
  if (d[0] & 8) cp.array_delim = ';';
  if (d[0] & 16) cp.escape = '\\';
  std::string buf(reinterpret_cast<const char*>(d) + 1, n - 1);
  const char* p = buf.data();
  const char* end = p + buf.size();
  try {
    while (p < end) {
      std::vector<std::string> row;
      std::vector<std::unique_ptr<char[]>> tmp;
      bool try_single_thread = false;
      const char* q = import_export::delimited_parser::get_row(
          p, end, end, cp, nullptr, row, tmp, try_single_thread, filter_empty);
      for (auto& s : row) {
        std::vector<std::string> arr;
        try {
          import_export::delimited_parser::parse_string_array(s, cp, arr);
        } catch (const std::exception&) {
        }
      }
      if (q <= p) break;
      p = q;
    }
  } catch (const std::exception&) {
  }
  return 0;
}
