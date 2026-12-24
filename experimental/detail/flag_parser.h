#pragma once

#include "feature_flags.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace croak {
namespace experimental {
namespace detail {

size_t flagIndex(FeatureFlag flag);
void setBit(uint32_t& mask, std::vector<FlagSource>& sources, FeatureFlag flag,
            bool on, FlagSource source);
bool parseBoolToken(const std::string& raw, bool& out);
bool applyListText(const std::string& text, uint32_t& mask,
                   std::vector<FlagSource>& sources, FlagSource source,
                   std::string* error);
bool parseConfigObject(const std::string& text, uint32_t& mask,
                       std::vector<FlagSource>& sources, std::string& error);

}
}
}
