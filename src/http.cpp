#include "croak/http.h"
#include <cctype>
#include <cstdlib>

namespace croak {
namespace {

bool iequals(const std::string& a, const char* b) {
  size_t i = 0;
  for (; i < a.size() && b[i]; ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
      return false;
  }
  return i == a.size() && b[i] == '\0';
}

bool iequals(const std::string& a, const std::string& b) {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i])))
      return false;
  }
  return true;
}

std::string lowerAscii(const std::string& s) {
  std::string out = s;
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

int hexval(uint8_t c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

size_t findCRLF(const Bytes& b, size_t from) {
  for (size_t i = from; i + 1 < b.size(); ++i) {
    if (b[i] == '\r' && b[i + 1] == '\n') return i;
  }
  return SIZE_MAX;
}

std::string trim(std::string s) {
  size_t a = 0, b = s.size();
  while (a < b && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
  while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
  return s.substr(a, b - a);
}

bool parseDecimal(size_t& value, const std::string& token) {
  if (token.empty()) return false;
  size_t v = 0;
  for (char c : token) {
    if (c < '0' || c > '9') return false;
    const size_t d = static_cast<size_t>(c - '0');
    if (v > (SIZE_MAX - d) / 10) return false;
    v = v * 10 + d;
  }
  value = v;
  return true;
}

std::vector<std::string> splitComma(const std::string& s) {
  std::vector<std::string> out;
  size_t pos = 0;
  for (;;) {
    const size_t c = s.find(',', pos);
    out.push_back(trim(s.substr(pos, c == std::string::npos ? c : c - pos)));
    if (c == std::string::npos) break;
    pos = c + 1;
  }
  return out;
}

}

Bytes serializeRequest(const HttpRequest& req) {
  Bytes out;
  append(out, req.method.c_str());
  append(out, " ");
  append(out, req.path.c_str());
  append(out, " HTTP/1.1\r\n");
  append(out, "Host: ");
  append(out, req.host.c_str());
  append(out, "\r\n");
  bool hasContentLength = false;
  for (const auto& [name, value] : req.headers) {
    if (iequals(name, "host") || iequals(name, "connection") ||
        iequals(name, "transfer-encoding") || iequals(name, "content-length")) {
      if (iequals(name, "content-length")) hasContentLength = true;
      continue;
    }
    append(out, name.c_str());
    append(out, ": ");
    append(out, value.c_str());
    append(out, "\r\n");
  }
  if (!hasContentLength && !req.body.empty()) {
    append(out, "Content-Length: ");
    append(out, std::to_string(req.body.size).c_str());
    append(out, "\r\n");
  }
  append(out, "Connection: close\r\n\r\n");
  append(out, req.body);
  return out;
}

void HttpResponseParser::reset() {
  state_ = State::Head;
  buf_.clear();
  bodyRemaining_ = 0;
  trailerPos_ = 0;
}

HttpStatus HttpResponseParser::finish() {
  if (state_ == State::CloseBody) {
    state_ = State::Done;
    return HttpStatus::Ok;
  }
  return state_ == State::Done ? HttpStatus::Ok : HttpStatus::Error;
}

HttpStatus HttpResponseParser::feed(View chunk, HttpResponse& out) {
  if (state_ == State::Done) return HttpStatus::Ok;
  if (state_ == State::Failed) return HttpStatus::Error;
  append(buf_, chunk);
  if (buf_.size() > (64u << 20) + 65536) {
    state_ = State::Failed;
    return HttpStatus::Error;
  }

  for (;;) {
    switch (state_) {
      case State::Head: {
        const size_t end = findCRLF(buf_, 0);
        if (end == SIZE_MAX) return HttpStatus::NeedMore;
        if (end < 13 || end > 65536 || std::memcmp(buf_.data(), "HTTP/1.", 7) != 0 ||
            (buf_[7] != '0' && buf_[7] != '1') || buf_[8] != ' ' ||
            buf_[9] < '0' || buf_[9] > '9' ||
            buf_[10] < '0' || buf_[10] > '9' ||
            buf_[11] < '0' || buf_[11] > '9' || buf_[12] != ' ') {
          state_ = State::Failed;
          return HttpStatus::Error;
        }
        const uint16_t status = static_cast<uint16_t>((buf_[9] - '0') * 100 +
                                                     (buf_[10] - '0') * 10 +
                                                     (buf_[11] - '0'));
        const std::string line(reinterpret_cast<const char*>(buf_.data()), end);
        const std::string statusText = trim(line.substr(13));
        Headers heads;
        size_t pos = end + 2;
        for (;;) {
          if (pos > 65536) { state_ = State::Failed; return HttpStatus::Error; }
          const size_t hend = findCRLF(buf_, pos);
          if (hend == SIZE_MAX) return HttpStatus::NeedMore;
          if (hend == pos) {
            buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(hend + 2));
            break;
          }
          const std::string hline(reinterpret_cast<const char*>(buf_.data() + pos), hend - pos);
          if (std::isspace(static_cast<unsigned char>(hline[0]))) {
            state_ = State::Failed;
            return HttpStatus::Error;
          }
          const size_t colon = hline.find(':');
          if (colon == std::string::npos || colon == 0) {
            state_ = State::Failed;
            return HttpStatus::Error;
          }
          heads.emplace_back(trim(hline.substr(0, colon)), trim(hline.substr(colon + 1)));
          pos = hend + 2;
        }
        if (status >= 100 && status < 200 && status != 101) {
          out.status = 0;
          out.statusText.clear();
          out.headers.clear();
          out.body.clear();
          bodyRemaining_ = 0;
          trailerPos_ = 0;
          break;
        }
        out.status = status;
        out.statusText = statusText;
        out.headers = std::move(heads);
        out.body.clear();
        bodyRemaining_ = 0;
        trailerPos_ = 0;
        if (status == 101 || status == 204 || status == 304) {
          state_ = State::Done;
          break;
        }
        bool hasCl = false, hasTe = false, seenCl = false;
        size_t cl = 0;
        std::vector<std::string> teTokens;
        for (const auto& [k, v] : out.headers) {
          if (iequals(k, "content-length")) {
            hasCl = true;
            for (const auto& tok : splitComma(v)) {
              size_t n = 0;
              if (!parseDecimal(n, tok) || (seenCl && n != cl)) {
                state_ = State::Failed;
                return HttpStatus::Error;
              }
              cl = n;
              seenCl = true;
            }
          } else if (iequals(k, "transfer-encoding")) {
            hasTe = true;
            for (const auto& tok : splitComma(v)) {
              if (tok.empty()) { state_ = State::Failed; return HttpStatus::Error; }
              teTokens.push_back(lowerAscii(tok));
            }
          }
        }
        if (hasCl && hasTe) { state_ = State::Failed; return HttpStatus::Error; }
        if (hasTe) {
          for (size_t i = 0; i + 1 < teTokens.size(); ++i) {
            if (teTokens[i] == "chunked") { state_ = State::Failed; return HttpStatus::Error; }
          }
          if (teTokens.back() == "chunked") state_ = State::ChunkSize;
          else state_ = State::CloseBody;
          break;
        }
        if (hasCl) {
          bodyRemaining_ = cl;
          state_ = cl == 0 ? State::Done : State::LengthBody;
        } else {
          state_ = State::CloseBody;
        }
        break;
      }
      case State::CloseBody: {
        if (!buf_.empty()) {
          out.body.insert(out.body.end(), buf_.begin(), buf_.end());
          buf_.clear();
        }
        return HttpStatus::NeedMore;
      }
      case State::LengthBody: {
        const size_t take = bodyRemaining_ < buf_.size() ? bodyRemaining_ : buf_.size();
        if (take) {
          out.body.insert(out.body.end(), buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(take));
          buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(take));
          bodyRemaining_ -= take;
        }
        if (bodyRemaining_ == 0) state_ = State::Done;
        else return HttpStatus::NeedMore;
        break;
      }
      case State::ChunkSize: {
        const size_t end = findCRLF(buf_, 0);
        if (end == SIZE_MAX) return HttpStatus::NeedMore;
        if (end > 256) { state_ = State::Failed; return HttpStatus::Error; }
        size_t n = 0;
        bool hasDigit = false;
        size_t i = 0;
        for (; i < end; ++i) {
          const int v = hexval(buf_[i]);
          if (v < 0) {
            if (hasDigit && buf_[i] == ';') break;
            if (hasDigit && std::isspace(static_cast<unsigned char>(buf_[i]))) {
              for (size_t j = i; j < end; ++j) {
                if (!std::isspace(static_cast<unsigned char>(buf_[j]))) {
                  state_ = State::Failed;
                  return HttpStatus::Error;
                }
              }
              break;
            }
            state_ = State::Failed;
            return HttpStatus::Error;
          }
          hasDigit = true;
          const size_t d = static_cast<size_t>(v);
          if (n > (SIZE_MAX - d) / 16) { state_ = State::Failed; return HttpStatus::Error; }
          n = n * 16 + d;
        }
        if (!hasDigit) { state_ = State::Failed; return HttpStatus::Error; }
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(end + 2));
        if (n == 0) { state_ = State::Trailers; trailerPos_ = 0; break; }
        bodyRemaining_ = n;
        state_ = State::ChunkData;
        break;
      }
      case State::ChunkData: {
        const size_t take = bodyRemaining_ < buf_.size() ? bodyRemaining_ : buf_.size();
        out.body.insert(out.body.end(), buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(take));
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(take));
        bodyRemaining_ -= take;
        if (bodyRemaining_ == 0) state_ = State::ChunkCrlf;
        else return HttpStatus::NeedMore;
        break;
      }
      case State::ChunkCrlf: {
        if (buf_.size() < 2) return HttpStatus::NeedMore;
        if (buf_[0] != '\r' || buf_[1] != '\n') { state_ = State::Failed; return HttpStatus::Error; }
        buf_.erase(buf_.begin(), buf_.begin() + 2);
        state_ = State::ChunkSize;
        break;
      }
      case State::Trailers: {
        for (;;) {
          const size_t hend = findCRLF(buf_, trailerPos_);
          if (hend == SIZE_MAX) return HttpStatus::NeedMore;
          if (hend == trailerPos_) {
            buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(hend + 2));
            state_ = State::Done;
            break;
          }
          const std::string hline(reinterpret_cast<const char*>(buf_.data() + trailerPos_),
                                  hend - trailerPos_);
          const size_t colon = hline.find(':');
          if (colon == std::string::npos) { state_ = State::Failed; return HttpStatus::Error; }
          out.headers.emplace_back(trim(hline.substr(0, colon)), trim(hline.substr(colon + 1)));
          trailerPos_ = hend + 2;
        }
        break;
      }
      case State::Done: return HttpStatus::Ok;
      case State::Failed: return HttpStatus::Error;
    }
  }
}

}
