// Fuzz the preprocessing applied to every raw client SQL string before it reaches Calcite
// (Shared/StringTransform.cpp): literal detection, password/key masking for logs, sanitizing
// of unquoted newlines/tabs, split and strip.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include "Shared/StringTransform.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  std::string q(reinterpret_cast<const char*>(d), n);
  try {
    find_string_literals(q);
  } catch (const std::exception&) {
  }
  try {
    hide_sensitive_data_from_query(q);
  } catch (const std::exception&) {
  }
  std::string s = q;
  remove_unquoted_newlines_linefeeds_and_tabs_from_sql_string(s);
  split(q, ",");
  split(q);
  strip(q);
  simple_sanitize(q);
  return 0;
}
