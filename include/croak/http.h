#pragma once
#include "croak/buffer.h"
#include <string>
#include <utility>
#include <vector>

namespace croak {

using Header = std::pair<std::string, std::string>;
using Headers = std::vector<Header>;

struct HttpRequest {
  std::string method = "GET";
  std::string scheme = "https";
  std::string host;
  std::string path = "/";
  Headers headers;
  View body;
};

struct HttpResponse {
  uint16_t status = 0;
  std::string statusText;
  Headers headers;
  Bytes body;
};

enum class HttpStatus { Ok = 0, NeedMore = 1, Error = 2 };

Bytes serializeRequest(const HttpRequest& req);

class HttpResponseParser {
 public:
  void reset();
  HttpStatus feed(View chunk, HttpResponse& out);
  HttpStatus finish();
  bool done() const { return state_ == State::Done; }
  bool closeDelimited() const { return state_ == State::CloseBody; }

 private:
  enum class State { Head, CloseBody, LengthBody, ChunkSize, ChunkData, ChunkCrlf, Trailers, Done, Failed };
  State state_ = State::Head;
  Bytes buf_;
  size_t bodyRemaining_ = 0;
  size_t trailerPos_ = 0;
};

}
