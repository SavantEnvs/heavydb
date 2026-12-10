// Fuzz the COPY option add_metadata_columns='...' (ImportExport/MetadataColumn.cpp): the column
// spec parser and its expression evaluator (ImportExport/ExpressionParser.cpp on the vendored
// muparserx). The whole input is the option string; the file path is fixed.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include "ImportExport/MetadataColumn.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  std::string s(reinterpret_cast<const char*>(d), n);
  try {
    import_export::parse_add_metadata_columns(s, "/data/dir/file_2020-01-02.csv");
  } catch (const std::exception&) {
  }
  return 0;
}
