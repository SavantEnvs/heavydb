// Fuzz geo value ingestion (Geospatial/Types.cpp, Geospatial/Compression.cpp): the WKT / hex-WKB
// strings that geo literals in SQL and geo columns in CSV import go through
// (GeoTypesFactory::getGeoColumns), then the coordinate compression the importer applies to a
// GEOINT-encoded column. Byte 0 picks the column type and encoding; the rest is the value.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>
#include "Geospatial/Compression.h"
#include "Geospatial/Types.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
  if (n < 1) return -1;
  static const SQLTypes types[] = {kPOINT, kMULTIPOINT, kLINESTRING, kMULTILINESTRING,
                                   kPOLYGON, kMULTIPOLYGON};
  SQLTypeInfo ti(types[d[0] % 6], false);
  const bool geoint = d[0] & 0x08;
  const bool validate = d[0] & 0x10;
  if (geoint) {
    // the catalog only allows COMPRESSED(32) on SRID 4326 columns
    ti.set_input_srid(4326);
    ti.set_output_srid(4326);
    ti.set_compression(kENCODING_GEOINT);
    ti.set_comp_param(32);
  }
  const std::string value(reinterpret_cast<const char*>(d) + 1, n - 1);
  std::vector<double> coords, bounds;
  std::vector<int> ring_sizes, poly_rings;
  try {
    if (Geospatial::GeoTypesFactory::getGeoColumns(
            value, ti, coords, bounds, ring_sizes, poly_rings, validate) &&
        !coords.empty()) {
      Geospatial::compress_coords(coords, ti);
    }
  } catch (const std::exception&) {
  }
  return 0;
}
