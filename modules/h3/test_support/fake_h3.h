#pragma once
#include "h3_client.h"
#include "qpack/qpack.h"
#include <map>
#include <string>
#include <vector>

namespace croak {
namespace h3 {
namespace test {

struct FakeStream {
  Bytes fromClient;
  Bytes toClient;
  bool clientFin = false;
  bool serverFin = false;
  bool reset = false;
  uint64_t resetCode = 0;
  bool typePrefixSent = false;
};

class FakeH3IO final : public H3StreamIO {
 public:
  uint64_t openUnidirectional() override;
  uint64_t openBidirectional() override;
  uint64_t acceptPeerStream() override;
  bool send(uint64_t id, View data, bool fin) override;
  int recv(uint64_t id, uint8_t* dst, size_t max) override;
  void reset(uint64_t id, uint64_t code) override;
  void closeConnection(uint64_t code) override;
  bool isClosed() const override { return closed_; }

  FakeStream& serverStream(uint64_t id);
  void serverSend(uint64_t id, View data, bool fin = false);
  void serverRegister(uint64_t id);
  const std::vector<uint64_t>& clientStreams() const { return clientStreams_; }
  uint64_t closeCode() const { return closeCode_; }

 private:
  std::map<uint64_t, FakeStream> streams_;
  std::vector<uint64_t> clientStreams_;
  std::vector<uint64_t> peerStreams_;
  uint64_t nextUni_ = 2;
  uint64_t nextBidi_ = 0;
  bool closed_ = false;
  uint64_t closeCode_ = 0;
};

struct FakeRequest {
  uint64_t streamId = 0;
  std::string method;
  std::string path;
  Bytes body;
  std::vector<H3Header> headers;
  bool complete = false;
};

class FakeH3Server {
 public:
  explicit FakeH3Server(FakeH3IO& io);

  void pump();
  void sendGoAway(uint64_t lastStreamId);
  void respond(uint64_t streamId, uint16_t status, const std::string& body,
               const std::vector<H3Header>& headers = {},
               const std::vector<H3Header>& trailers = {});
  void enableServerDynamicTable(uint64_t capacity);
  Bytes serverInsertStaticName(uint64_t staticIdx, const std::string& value);
  Bytes serverInsertLiteral(const std::string& name, const std::string& value);
  Bytes encodeDynamicHeaders(const std::vector<H3Header>& headers);

  const FakeRequest& request(uint64_t streamId) const;
  const std::map<uint64_t, FakeRequest>& requests() const { return requests_; }
  const std::vector<qpack::DecoderInstruction>& decoderAcks() const {
    return decoderAcks_;
  }
  bool receivedClientSettings() const { return receivedSettings_; }
  H3Settings clientSettings() const { return clientSettings_; }
  uint64_t clientInsertCount() const { return clientQpackDec_.insertCount(); }
  uint64_t serverInsertCount() const { return serverQpackEnc_.table().insertCount(); }
  uint64_t closeCode() const { return io_.closeCode(); }

 private:
  void ensureServerStreams();
  void handleControl(uint64_t id, FakeStream& s);
  void handleQpackEncoder(uint64_t id, FakeStream& s);
  void handleQpackDecoder(uint64_t id, FakeStream& s);
  void handleRequest(uint64_t id, FakeStream& s);
  void finishRequest(uint64_t id, FakeRequest& req);

  FakeH3IO& io_;
  H3Settings clientSettings_;
  bool receivedSettings_ = false;
  bool goAwaySent_ = false;
  uint64_t serverControl_ = 0;
  uint64_t serverQpackEncStream_ = 0;
  uint64_t serverQpackDecStream_ = 0;
  qpack::Decoder clientQpackDec_;
  qpack::Encoder serverQpackEnc_;
  uint64_t clientAckedInserts_ = 0;
  uint64_t serverKnownReceived_ = 0;
  std::map<uint64_t, FakeRequest> requests_;
  std::vector<qpack::DecoderInstruction> decoderAcks_;
};

}
}
}
