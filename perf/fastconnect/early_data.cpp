#include "fastconnect.h"
#include <openssl/ssl.h>

namespace croak {
namespace fastconnect {

bool isReplaySafeMethod(const std::string& method) {

  return method == "GET" || method == "HEAD";
}

EarlyDataDecision evaluateEarlyDataEligibility(const SSL_SESSION* session,
                                               bool earlyDataEnabled,
                                               const std::string& method) {
  if (!earlyDataEnabled) return {false, "early_data_disabled"};
  if (!session) return {false, "no_session_offered"};
  if (SSL_SESSION_early_data_capable(session) != 1) {
    return {false, "session_not_early_data_capable"};
  }
  if (!isReplaySafeMethod(method)) {
    return {false, "unsafe_replayable_method:" + (method.empty() ? "<empty>" : method)};
  }
  return {true, "ok"};
}

EarlyDataDecision applyEarlyDataPolicy(SSL* ssl, const SSL_SESSION* session,
                                       SessionTicketStore& store,
                                       bool earlyDataEnabled,
                                       const std::string& method) {

  const EarlyDataDecision decision =
      evaluateEarlyDataEligibility(session, earlyDataEnabled, method);
  if (ssl) SSL_set_early_data_enabled(ssl, decision.eligible ? 1 : 0);
  if (decision.eligible) {
    store.recordEarlyDataEligible();
  } else if (session && SSL_SESSION_early_data_capable(session) == 1) {
    store.recordEarlyDataBlocked();
  }
  return decision;
}

bool earlyDataAccepted(const SSL* ssl) {
  return ssl && SSL_early_data_accepted(ssl) == 1;
}

bool inEarlyData(const SSL* ssl) {
  return ssl && SSL_in_early_data(ssl) == 1;
}

std::string earlyDataReasonString(const SSL* ssl) {
  if (!ssl) return "unknown";
  const char* s = SSL_early_data_reason_string(SSL_get_early_data_reason(ssl));
  return s ? s : "unknown";
}

bool configureQuicEarlyDataContext(SSL* ssl, View context) {
  if (!ssl) return false;
  return SSL_set_quic_early_data_context(ssl, context.data, context.size) == 1;
}

}
}
