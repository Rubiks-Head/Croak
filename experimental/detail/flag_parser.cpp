#include "flag_parser.h"

#include <algorithm>
#include <cctype>
#include <set>

namespace croak {
namespace experimental {
namespace detail {
namespace {

std::string trim(const std::string& s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

std::string upper(std::string s) {
  for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}

bool isGroupKey(const std::string& norm) {
  static const std::set<std::string> keys = {
      "EXPERIMENTAL", "CROAK_EXPERIMENTAL", "EXPERIMENTAL_FEATURES",
      "FEATURES", "FLAGS", "ENABLE", "ENABLED",
  };
  return keys.count(norm) != 0;
}

class ConfigParser {
 public:
  ConfigParser(const std::string& text, uint32_t& mask,
               std::vector<FlagSource>& sources, std::string& error)
      : s_(text), mask_(mask), sources_(sources), error_(error) {}

  bool parse() {
    skip();
    if (!parseObject(0)) return false;
    skip();

    for (;;) {
      skip();
      if (p_ == s_.size()) return true;
      if (s_[p_] == ';') { ++p_; continue; }
      if (s_.compare(p_, 8, "as const") == 0) { p_ += 8; continue; }
      if (s_.compare(p_, 10, "satisfies ") == 0) {
        p_ += 10;
        while (p_ < s_.size() && s_[p_] != ';' && s_[p_] != '\n') ++p_;
        continue;
      }
      fail("unexpected trailing content after config object: '" + s_.substr(p_, 24) + "'");
      return false;
    }
  }

 private:
  void fail(const std::string& msg) {
    if (error_.empty()) error_ = msg;
  }
  void skip() {
    for (;;) {
      while (p_ < s_.size() && std::isspace(static_cast<unsigned char>(s_[p_]))) ++p_;
      if (p_ + 1 < s_.size() && s_[p_] == '/' && s_[p_ + 1] == '/') {
        p_ += 2;
        while (p_ < s_.size() && s_[p_] != '\n') ++p_;
        continue;
      }
      if (p_ + 1 < s_.size() && s_[p_] == '/' && s_[p_ + 1] == '*') {
        p_ += 2;
        while (p_ + 1 < s_.size() && !(s_[p_] == '*' && s_[p_ + 1] == '/')) ++p_;
        if (p_ + 1 >= s_.size()) { p_ = s_.size(); fail("unterminated block comment"); }
        else p_ += 2;
        continue;
      }
      return;
    }
  }
  bool consume(char c) {
    skip();
    if (p_ < s_.size() && s_[p_] == c) { ++p_; return true; }
    return false;
  }
  bool parseString(std::string& out) {
    if (p_ >= s_.size() || (s_[p_] != '"' && s_[p_] != '\'')) return false;
    const char quote = s_[p_++];
    while (p_ < s_.size() && s_[p_] != quote) {
      char c = s_[p_++];
      if (c == '\\' && p_ < s_.size()) {
        c = s_[p_++];
        if (c == 'n') c = '\n';
        else if (c == 't') c = '\t';
        else if (c == 'r') c = '\r';
      }
      out += c;
    }
    if (p_ >= s_.size() || s_[p_] != quote) { fail("unterminated string literal"); return false; }
    ++p_;
    return true;
  }
  bool parseWord(std::string& out) {
    const size_t start = p_;
    while (p_ < s_.size() &&
           (std::isalnum(static_cast<unsigned char>(s_[p_])) ||
            s_[p_] == '_' || s_[p_] == '-' || s_[p_] == '$')) ++p_;
    if (p_ == start) return false;
    out = s_.substr(start, p_ - start);
    return true;
  }
  bool parseList(std::vector<std::string>& items) {
    if (!consume('[')) return false;
    skip();
    if (consume(']')) return true;
    for (;;) {
      std::string item;
      if (!parseString(item)) {
        if (!parseWord(item)) { fail("invalid array element in experimental config"); return false; }
      }
      items.push_back(item);
      skip();
      if (consume(',')) { skip(); if (consume(']')) return true; continue; }
      if (consume(']')) return true;
      fail("expected ',' or ']' in experimental config array");
      return false;
    }
  }
  void parseScalar(std::string& token, bool& boolVal) {
    std::string raw;
    if (p_ < s_.size() && (s_[p_] == '"' || s_[p_] == '\'')) {
      if (!parseString(raw)) { fail("invalid string value"); return; }
    } else if (!parseWord(raw)) {
      fail("invalid value in experimental config");
      return;
    }
    token = upper(trim(raw));
    boolVal = false;
    parseBoolToken(raw, boolVal);
  }
  bool parseObject(int depth) {
    if (depth > 8) { fail("experimental config nesting too deep"); return false; }
    skip();

    if (depth == 0) {
      const size_t save = p_;
      bool sawDecl = false;
      bool matched = false;
      std::string kw;
      while (parseWord(kw)) {
        if (kw == "export" || kw == "const" || kw == "let" || kw == "var") {
          sawDecl = true;
          skip();
          continue;
        }
        if (sawDecl && consume('=')) matched = true;
        break;
      }
      if (!matched) p_ = save;
    }
    if (!consume('{')) { fail("expected '{' in experimental config"); return false; }
    skip();
    if (consume('}')) return true;
    for (;;) {
      skip();
      std::string key;
      if (p_ < s_.size() && (s_[p_] == '"' || s_[p_] == '\'')) {
        if (!parseString(key)) return false;
      } else if (!parseWord(key)) {
        fail("expected property key in experimental config");
        return false;
      }
      const std::string norm = normalizeFlagName(key);
      skip();
      if (consume(':')) {
        skip();
        if (p_ < s_.size() && s_[p_] == '{') {
          if (!isGroupKey(norm)) {
            fail("nested object not allowed for experimental flag '" + key + "'");
            return false;
          }
          if (!parseObject(depth + 1)) return false;
        } else if (p_ < s_.size() && s_[p_] == '[') {
          if (!isGroupKey(norm)) {
            fail("array not allowed for experimental flag '" + key + "'");
            return false;
          }
          std::vector<std::string> items;
          if (!parseList(items)) return false;
          for (const auto& item : items) {
            if (!applyListText(item, mask_, sources_, FlagSource::Config, &error_)) return false;
          }
        } else {
          std::string token;
          bool boolVal = false;
          parseScalar(token, boolVal);
          if (!error_.empty()) return false;
          if (isGroupKey(norm)) {
            if (token == "NONE") {
              mask_ = 0;
              std::fill(sources_.begin(), sources_.end(), FlagSource::Default);
            } else if (!applyListText(token, mask_, sources_, FlagSource::Config, &error_)) {
              return false;
            }
          } else {
            if (token == "ALL" || token == "NONE" || !parseBoolToken(token, boolVal)) {
              fail("invalid boolean value '" + token + "' for experimental flag '" + key + "'");
              return false;
            }
            FeatureFlag flag = FeatureFlag::None;
            if (!flagFromName(norm, flag)) {
              fail("unknown experimental flag '" + key + "'");
              return false;
            }
            setBit(mask_, sources_, flag, boolVal, FlagSource::Config);
          }
        }
      } else if (isGroupKey(norm)) {
        fail("group key '" + key + "' requires a value");
        return false;
      } else {
        FeatureFlag flag = FeatureFlag::None;
        if (!flagFromName(norm, flag)) {
          fail("unknown experimental flag '" + key + "'");
          return false;
        }
        setBit(mask_, sources_, flag, true, FlagSource::Config);
      }
      skip();
      if (consume(',')) { skip(); if (consume('}')) return true; continue; }
      if (consume('}')) return true;
      fail("expected ',' or '}' in experimental config object");
      return false;
    }
  }

  const std::string& s_;
  size_t p_ = 0;
  uint32_t& mask_;
  std::vector<FlagSource>& sources_;
  std::string& error_;
};

}

size_t flagIndex(FeatureFlag flag) {
  const uint32_t bit = maskOf(flag);
  if (bit == 0 || (bit & (bit - 1)) != 0) return flagRegistry().size();
  for (size_t i = 0; i < flagRegistry().size(); ++i) {
    if (flagRegistry()[i].flag == flag) return i;
  }
  return flagRegistry().size();
}

void setBit(uint32_t& mask, std::vector<FlagSource>& sources, FeatureFlag flag,
            bool on, FlagSource source) {
  const size_t idx = flagIndex(flag);
  if (idx >= sources.size()) return;
  if (on) mask |= maskOf(flag);
  else mask &= ~maskOf(flag);
  sources[idx] = on ? source : FlagSource::Default;
}

bool parseBoolToken(const std::string& raw, bool& out) {
  const std::string s = upper(trim(raw));
  if (s == "1" || s == "TRUE" || s == "ON" || s == "YES" || s == "ENABLED") {
    out = true;
    return true;
  }
  if (s == "0" || s == "FALSE" || s == "OFF" || s == "NO" || s == "DISABLED") {
    out = false;
    return true;
  }
  return false;
}

bool applyListText(const std::string& text, uint32_t& mask,
                   std::vector<FlagSource>& sources, FlagSource source,
                   std::string* error) {
  std::string buf = text;
  for (char& c : buf) {
    if (c == ',' || c == ';' || c == '\t' || c == '\n' || c == '\r') c = ' ';
  }
  size_t pos = 0;
  while (pos < buf.size()) {
    while (pos < buf.size() && buf[pos] == ' ') ++pos;
    const size_t start = pos;
    while (pos < buf.size() && buf[pos] != ' ') ++pos;
    const std::string token = buf.substr(start, pos - start);
    if (token.empty()) continue;

    bool on = true;
    std::string name = token;
    if (name[0] == '+' || name[0] == '-' || name[0] == '!') {
      on = name[0] != '-' && name[0] != '!';
      name.erase(0, 1);
    }
    const size_t eq = name.find('=');
    if (eq != std::string::npos) {
      const std::string rhs = name.substr(eq + 1);
      name = name.substr(0, eq);
      if (!parseBoolToken(rhs, on)) {
        if (error) *error = "invalid boolean value in token '" + token + "'";
        return false;
      }
    }
    const std::string norm = normalizeFlagName(name);
    if (norm == "ALL" && eq == std::string::npos) {
      mask = maskOf(FeatureFlag::All);
      std::fill(sources.begin(), sources.end(), FlagSource::Default);
      for (const auto& info : flagRegistry()) setBit(mask, sources, info.flag, true, source);
      continue;
    }
    if (norm == "NONE" && eq == std::string::npos) {
      mask = 0;
      std::fill(sources.begin(), sources.end(), FlagSource::Default);
      continue;
    }
    FeatureFlag flag = FeatureFlag::None;
    if (!flagFromName(norm, flag)) {
      if (error) *error = "unknown experimental flag '" + name + "'";
      return false;
    }
    setBit(mask, sources, flag, on, on ? source : FlagSource::Default);
  }
  return true;
}

bool parseConfigObject(const std::string& text, uint32_t& mask,
                       std::vector<FlagSource>& sources, std::string& error) {
  ConfigParser parser(text, mask, sources, error);
  return parser.parse();
}

}
}
}
