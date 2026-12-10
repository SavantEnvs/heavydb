// Fuzz the SQL string functions (StringOps/StringOps.cpp): REGEXP_REPLACE/SUBSTR/COUNT, JSON_VALUE,
// SPLIT_PART, OVERLAY, LPAD/RPAD, TRIM, REPLACE, URL/BASE64 encode/decode, POSITION, HASH,
// LEVENSHTEIN, JAROWINKLER, TRY_CAST ... The input picks a chain of 1-3 ops and their literal
// arguments (strings / integers, laid out as the SQL translator builds them, see
// gen_string_op() in StringOps.cpp and Tests/StringDictionaryTest.cpp), then applies them to
// the remaining bytes. LLM_TRANSFORM (an HTTP call) is never built. Integer literals are
// bounded to +-4096: a REPEAT/LPAD of 2^62 is an allocation limit, not a memory-safety bug.
#include <fuzzer/FuzzedDataProvider.h>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <string>
#include <vector>
#include "StringOps/StringOps.h"

using namespace StringOps_Namespace;

namespace {
enum Arg { S, I };  // string or integer literal
struct OpSpec {
  SqlStringOpKind kind;
  std::vector<Arg> args;  // literal slots 1..n
  bool numeric;           // returns BIGINT, evaluated with numericEval
};
const std::vector<OpSpec> kOps = {
    {SqlStringOpKind::LOWER, {}, false},
    {SqlStringOpKind::UPPER, {}, false},
    {SqlStringOpKind::INITCAP, {}, false},
    {SqlStringOpKind::REVERSE, {}, false},
    {SqlStringOpKind::REPEAT, {I}, false},
    {SqlStringOpKind::CONCAT, {S}, false},
    {SqlStringOpKind::RCONCAT, {S}, false},
    {SqlStringOpKind::LPAD, {I, S}, false},
    {SqlStringOpKind::RPAD, {I, S}, false},
    {SqlStringOpKind::TRIM, {S}, false},
    {SqlStringOpKind::LTRIM, {S}, false},
    {SqlStringOpKind::RTRIM, {S}, false},
    {SqlStringOpKind::SUBSTRING, {I}, false},
    {SqlStringOpKind::SUBSTRING, {I, I}, false},
    {SqlStringOpKind::OVERLAY, {S, I}, false},
    {SqlStringOpKind::OVERLAY, {S, I, I}, false},
    {SqlStringOpKind::REPLACE, {S, S}, false},
    {SqlStringOpKind::SPLIT_PART, {S, I}, false},
    {SqlStringOpKind::REGEXP_REPLACE, {S, S, I, I, S}, false},
    {SqlStringOpKind::REGEXP_SUBSTR, {S, I, I, S, I}, false},
    {SqlStringOpKind::REGEXP_COUNT, {S, I, S}, true},
    {SqlStringOpKind::JSON_VALUE, {S}, false},
    {SqlStringOpKind::BASE64_ENCODE, {}, false},
    {SqlStringOpKind::BASE64_DECODE, {}, false},
    {SqlStringOpKind::URL_ENCODE, {}, false},
    {SqlStringOpKind::URL_DECODE, {}, false},
    {SqlStringOpKind::POSITION, {S}, true},
    {SqlStringOpKind::POSITION, {S, I}, true},
    {SqlStringOpKind::JAROWINKLER_SIMILARITY, {S}, true},
    {SqlStringOpKind::LEVENSHTEIN_DISTANCE, {S}, true},
    {SqlStringOpKind::HASH, {}, true},
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  std::deque<std::string> strings;  // Datum::stringval points into these
  std::vector<StringOpInfo> infos;
  bool numeric = false;
  const int n_ops = fdp.ConsumeIntegralInRange<int>(1, 3);
  bool repeated = false;
  for (int k = 0; k < n_ops && !numeric; ++k) {
    const OpSpec& op = kOps[fdp.ConsumeIntegralInRange<size_t>(0, kOps.size() - 1)];
    // REPEAT multiplies the length: chaining REPEAT(4096) three times asks for 2^36 x input
    // bytes, an allocation limit rather than a memory-safety bug. Allow one REPEAT per chain,
    // with a small count.
    const bool is_repeat = op.kind == SqlStringOpKind::REPEAT;
    if (is_repeat && repeated) {
      continue;
    }
    repeated |= is_repeat;
    LiteralArgMap lits;
    size_t slot = 1;
    for (Arg a : op.args) {
      Datum d{};
      if (a == S) {
        strings.push_back(fdp.ConsumeRandomLengthString(32));
        d.stringval = &strings.back();
        lits.emplace(slot++, std::make_pair(kTEXT, d));
      } else {
        d.bigintval = is_repeat ? fdp.ConsumeIntegralInRange<int64_t>(-2, 16)
                                : fdp.ConsumeIntegralInRange<int64_t>(-4096, 4096);
        lits.emplace(slot++, std::make_pair(kBIGINT, d));
      }
    }
    // a numeric op must be the last one in a chain, as in the translator
    numeric = op.numeric;
    infos.emplace_back(op.kind, numeric ? SQLTypeInfo(kBIGINT) : SQLTypeInfo(kTEXT, false), lits);
  }
  // Bound the value the ops run on: REPLACE/REPEAT/CONCAT chains multiply its length, and a
  // multi-gigabyte intermediate string is an allocation limit, not a memory-safety bug.
  const std::string input = fdp.ConsumeRandomLengthString(512);
  // An empty string is how the engine represents a dictionary-encoded NULL (NullableStrType,
  // StringOps::operator()(const std::string&)): the dictionary never stores "" and never runs a
  // string op on it, so a NULL input never reaches the ops. Empty strings produced *inside* a
  // chain are still handled by StringOps itself (it stops the chain on a NULL result).
  if (input.empty()) {
    return 0;
  }
  try {
    StringOps ops(infos);
    if (numeric) {
      ops.numericEval(input);
    } else {
      ops(input);
      std::string storage;
      ops.evalViewOrCopy(input, storage);
    }
  } catch (const std::exception&) {
  }
  return 0;
}
