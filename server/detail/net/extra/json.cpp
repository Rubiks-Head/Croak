#include "detail/net/common.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace croak {
namespace relay {
namespace {

std::string escapeJson(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  return out;
}

void serializeJson(const Json& v, std::string& out) {
  switch (v.type) {
    case Json::Type::Null: out += "null"; break;
    case Json::Type::Bool: out += v.boolean ? "true" : "false"; break;
    case Json::Type::Num: out += std::to_string(v.number); break;
    case Json::Type::Str: out += '"'; out += escapeJson(v.str); out += '"'; break;
    case Json::Type::Arr: {
      out += '[';
      for (size_t i = 0; i < v.arr.size(); ++i) {
        if (i) out += ',';
        serializeJson(v.arr[i], out);
      }
      out += ']';
      break;
    }
    case Json::Type::Obj: {
      out += '{';
      for (size_t i = 0; i < v.obj.size(); ++i) {
        if (i) out += ',';
        out += '"'; out += escapeJson(v.obj[i].first); out += "\":";
        serializeJson(v.obj[i].second, out);
      }
      out += '}';
      break;
    }
  }
}

class JsonParser {
 public:
  JsonParser(const uint8_t* p, size_t n) : p_(p), end_(p + n) {}
  bool parse(Json& out, std::string& err) {
    skip();
    if (!value(out)) { err = "invalid JSON"; return false; }
    skip();
    return p_ == end_;
  }
 private:
  void skip() { while (p_ < end_ && std::isspace(*p_)) ++p_; }
  bool lit(const char* s) {
    const size_t n = std::strlen(s);
    if (static_cast<size_t>(end_ - p_) < n || std::memcmp(p_, s, n) != 0) return false;
    p_ += n;
    return true;
  }
  bool hex4(uint32_t& cp) {
    if (end_ - p_ < 4) return false;
    cp = 0;
    for (int i = 0; i < 4; ++i) {
      const uint8_t c = *p_++;
      cp <<= 4;
      if (c >= '0' && c <= '9') cp |= c - '0';
      else if (c >= 'a' && c <= 'f') cp |= c - 'a' + 10;
      else if (c >= 'A' && c <= 'F') cp |= c - 'A' + 10;
      else return false;
    }
    return true;
  }
  static void appendUtf8(std::string& s, uint32_t cp) {
    if (cp < 0x80) s += static_cast<char>(cp);
    else if (cp < 0x800) {
      s += static_cast<char>(0xc0 | (cp >> 6));
      s += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
      s += static_cast<char>(0xe0 | (cp >> 12));
      s += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      s += static_cast<char>(0x80 | (cp & 0x3f));
    }
  }
  bool string(std::string& out) {
    if (p_ == end_ || *p_ != '"') return false;
    ++p_;
    while (p_ < end_ && *p_ != '"') {
      const uint8_t c = *p_++;
      if (c == '\\') {
        if (p_ == end_) return false;
        const uint8_t e = *p_++;
        switch (e) {
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'b': out += '\b'; break;
          case 'f': out += '\f'; break;
          case 'n': out += '\n'; break;
          case 'r': out += '\r'; break;
          case 't': out += '\t'; break;
          case 'u': {
            uint32_t cp = 0;
            if (!hex4(cp)) return false;
            appendUtf8(out, cp);
            break;
          }
          default: return false;
        }
      } else if (c < 0x20) return false;
      else out += static_cast<char>(c);
    }
    if (p_ == end_ || *p_ != '"') return false;
    ++p_;
    return true;
  }
  bool value(Json& out) {
    if (depth_ >= 64) return false;
    struct DepthGuard {
      size_t& d;
      ~DepthGuard() { --d; }
    } guard{depth_};
    ++depth_;
    skip();
    if (p_ == end_) return false;
    const uint8_t c = *p_;
    if (c == '"') {
      out = Json::makeObject();
      out.type = Json::Type::Str;
      return string(out.str);
    }
    if (c == '{') {
      ++p_;
      out = Json::makeObject();
      skip();
      if (p_ < end_ && *p_ == '}') { ++p_; return true; }
      for (;;) {
        skip();
        std::string key;
        if (!string(key)) return false;
        skip();
        if (p_ == end_ || *p_ != ':') return false;
        ++p_;
        Json child;
        if (!value(child)) return false;
        out.set(key, std::move(child));
        skip();
        if (p_ == end_) return false;
        if (*p_ == '}') { ++p_; return true; }
        if (*p_ != ',') return false;
        ++p_;
      }
    }
    if (c == '[') {
      ++p_;
      out = Json::makeArray();
      skip();
      if (p_ < end_ && *p_ == ']') { ++p_; return true; }
      for (;;) {
        Json child;
        if (!value(child)) return false;
        out.arr.push_back(std::move(child));
        skip();
        if (p_ == end_) return false;
        if (*p_ == ']') { ++p_; return true; }
        if (*p_ != ',') return false;
        ++p_;
      }
    }
    if (lit("true")) { out = Json::boolVal(true); return true; }
    if (lit("false")) { out = Json::boolVal(false); return true; }
    if (lit("null")) { out.type = Json::Type::Null; return true; }
    const uint8_t* start = p_;
    if (*p_ == '-') ++p_;
    while (p_ < end_ && std::isdigit(*p_)) ++p_;
    if (p_ < end_ && *p_ == '.') {
      ++p_;
      while (p_ < end_ && std::isdigit(*p_)) ++p_;
    }
    if (p_ < end_ && (*p_ == 'e' || *p_ == 'E')) {
      ++p_;
      if (p_ < end_ && (*p_ == '+' || *p_ == '-')) ++p_;
      while (p_ < end_ && std::isdigit(*p_)) ++p_;
    }
    if (p_ == start) return false;
    out = Json::numberVal(std::strtod(std::string(start, p_).c_str(), nullptr));
    return true;
  }
  const uint8_t* p_;
  const uint8_t* end_;
  size_t depth_ = 0;
};
}

Json Json::makeObject() { Json j; j.type = Type::Obj; return j; }
Json Json::makeArray() { Json j; j.type = Type::Arr; return j; }
Json Json::string(std::string s) {
  Json j; j.type = Type::Str; j.str = std::move(s); return j;
}
Json Json::numberVal(double n) {
  Json j; j.type = Type::Num; j.number = n; return j;
}
Json Json::boolVal(bool b) {
  Json j; j.type = Type::Bool; j.boolean = b; return j;
}
void Json::set(const std::string& key, Json value) {
  for (auto& kv : obj) {
    if (kv.first == key) { kv.second = std::move(value); return; }
  }
  obj.emplace_back(key, std::move(value));
}
const Json* Json::find(const std::string& key) const {
  for (const auto& kv : obj) if (kv.first == key) return &kv.second;
  return nullptr;
}
std::string Json::text(const std::string& def) const {
  return type == Type::Str ? str : def;
}
int Json::integer(int def) const {
  return type == Type::Num ? static_cast<int>(number) : def;
}

bool jsonParse(View in, Json& out, std::string& err) {
  JsonParser p(in.data, in.size);
  return p.parse(out, err);
}

Bytes jsonSerialize(const Json& value) {
  std::string s;
  serializeJson(value, s);
  return Bytes(s.begin(), s.end());
}

std::string jsonStringify(const Json& value) {
  std::string s;
  serializeJson(value, s);
  return s;
}

Json headersJson(const croak::Headers& headers) {
  Json arr = Json::makeArray();
  for (const auto& [k, v] : headers) {
    Json pair = Json::makeArray();
    pair.arr.push_back(Json::string(k));
    pair.arr.push_back(Json::string(v));
    arr.arr.push_back(std::move(pair));
  }
  return arr;
}

bool headersFromJson(const Json* node, croak::Headers& out) {
  out.clear();
  if (!node || node->type != Json::Type::Arr) return false;
  croak::Headers clean;
  for (const auto& item : node->arr) {
    if (item.type != Json::Type::Arr || item.arr.size() < 2 ||
        item.arr[0].type != Json::Type::Str || item.arr[1].type != Json::Type::Str) return false;
    if (!isValidHeaderName(viewOf(item.arr[0].str)) ||
        !isValidHeaderValue(viewOf(item.arr[1].str))) {
      out.clear();
      return false;
    }
    clean.emplace_back(trimOws(item.arr[0].str), trimOws(item.arr[1].str));
  }
  out = std::move(clean);
  return true;
}

croak::Headers headersFromJson(const Json* node) {
  croak::Headers out;
  headersFromJson(node, out);
  return out;
}

Json errorJson(const std::string& message) {
  Json j = Json::makeObject();
  j.set("name", Json::string("Error"));
  j.set("message", Json::string(message));
  return j;
}

}
}
