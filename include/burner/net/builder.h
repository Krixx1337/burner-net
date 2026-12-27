#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "curl/curl_http_client.h"
#include "export.h"
#include "http.h"

namespace burner::net {

template <typename TTransport>
class FluentClient;

template <typename TTransport>
class BURNER_API RequestBuilder {
public:
    RequestBuilder(FluentClient<TTransport>& client, HttpMethod method, std::string url)
        : m_client(&client) {
        m_request.method = method;
        m_request.url = std::move(url);
        // No explicit DNS policy: an empty strategy list with
        // use_client_defaults inherits the client's defaults at send time.
        m_request.dns_fallback.enabled = false;
        m_request.dns_fallback.strategies.clear();
        m_request.dns_fallback.use_client_defaults = true;
    }

    RequestBuilder& WithHeader(std::string_view name, std::string_view value) {
        m_request.headers.insert_or_assign(DarkString(name), DarkString(value));
        return *this;
    }

    RequestBuilder& WithBody(std::string_view body) {
        m_request.body = body;
        m_request.body_view = {};
        m_request.stream_payload_provider = {};
        m_request.streamed_payload_size = 0;
        return *this;
    }

    RequestBuilder& WithBodyView(std::string_view view) {
        m_request.body_view = view;
        m_request.body.clear();
        m_request.stream_payload_provider = {};
        m_request.streamed_payload_size = 0;
        return *this;
    }

    RequestBuilder& WithStreamedBody(std::size_t total_size, StreamPayloadCallback provider) {
        m_request.streamed_payload_size = total_size;
        m_request.stream_payload_provider = std::move(provider);
        m_request.body.clear();
        m_request.body_view = {};
        return *this;
    }

    RequestBuilder& WithEphemeralToken(TokenProvider provider) {
        m_request.bearer_token_provider = std::move(provider);
        return *this;
    }

    RequestBuilder& OnChunkReceived(ChunkCallback callback) {
        m_request.on_chunk_received = std::move(callback);
        return *this;
    }

    RequestBuilder& WithTimeoutSeconds(long seconds) {
        m_request.timeout_seconds = seconds;
        return *this;
    }

    RequestBuilder& WithConnectTimeoutSeconds(long seconds) {
        m_request.connect_timeout_seconds = seconds;
        return *this;
    }

    // After a connection setup failure with nothing sent, try this many more
    // times, each with `connect_timeout_seconds` to connect.
    RequestBuilder& WithConnectRetry(int attempts, long connect_timeout_seconds) {
        m_request.connect_retry.attempts = attempts;
        m_request.connect_retry.connect_timeout_seconds = connect_timeout_seconds;
        return *this;
    }

    RequestBuilder& FollowRedirects(bool enabled) {
        m_request.follow_redirects = enabled;
        return *this;
    }

    // Expresses an explicit "no DNS fallback" policy: a single attempt using
    // system DNS, even when the client was built with DoH defaults.
    RequestBuilder& DisableDnsFallback() {
        m_request.dns_fallback.enabled = false;
        m_request.dns_fallback.strategies.clear();
        m_request.dns_fallback.use_client_defaults = false;
        return *this;
    }

    [[nodiscard]] HttpResponse Send() {
        return m_client->Send(std::move(m_request));
    }

private:
    FluentClient<TTransport>* m_client = nullptr;
    HttpRequest m_request;
};

template <typename TTransport>
class BURNER_API FluentClient {
public:
    FluentClient(TTransport transport, DnsFallbackPolicy default_dns_fallback)
        : m_transport(std::move(transport)),
          m_default_dns_fallback(std::move(default_dns_fallback)) {}

    FluentClient(TTransport transport, DnsFallbackPolicy default_dns_fallback, ErrorCode unavailable_error)
        : m_transport(std::move(transport)),
          m_default_dns_fallback(std::move(default_dns_fallback)),
          m_unavailable_error(unavailable_error) {}

    [[nodiscard]] RequestBuilder<TTransport> Get(std::string url) {
        return RequestBuilder<TTransport>(*this, HttpMethod::Get, std::move(url));
    }

    [[nodiscard]] RequestBuilder<TTransport> Post(std::string url) {
        return RequestBuilder<TTransport>(*this, HttpMethod::Post, std::move(url));
    }

    [[nodiscard]] RequestBuilder<TTransport> Put(std::string url) {
        return RequestBuilder<TTransport>(*this, HttpMethod::Put, std::move(url));
    }

    [[nodiscard]] RequestBuilder<TTransport> Delete(std::string url) {
        return RequestBuilder<TTransport>(*this, HttpMethod::Delete, std::move(url));
    }

    [[nodiscard]] RequestBuilder<TTransport> Patch(std::string url) {
        return RequestBuilder<TTransport>(*this, HttpMethod::Patch, std::move(url));
    }

    [[nodiscard]] TTransport* Raw() { return &m_transport; }
    [[nodiscard]] const TTransport* Raw() const { return &m_transport; }

    [[nodiscard]] HttpResponse Send(HttpRequest request) {
        if (m_unavailable_error != ErrorCode::None) {
            HttpResponse response{};
            response.transport_code = static_cast<int>(CURLE_FAILED_INIT);
            response.transport_error = m_unavailable_error;
            return response;
        }
        // An empty strategy list with use_client_defaults inherits the client
        // defaults. This covers both builder-created requests and
        // default-constructed HttpRequest values sent directly, so hardened
        // DoH policy cannot be bypassed by skipping the builder. A non-empty
        // list, or use_client_defaults == false, is an explicit per-request
        // policy and is preserved as-is.
        if (request.dns_fallback.strategies.empty() &&
            request.dns_fallback.use_client_defaults &&
            !m_default_dns_fallback.strategies.empty()) {
            request.dns_fallback = m_default_dns_fallback;
            request.dns_fallback.use_client_defaults = false;
        }
        return m_transport.Send(request);
    }

private:
    TTransport m_transport;
    DnsFallbackPolicy m_default_dns_fallback;
    ErrorCode m_unavailable_error = ErrorCode::None;
};

enum class ClientProfile {
    Standard,
    Hardened
};

class BURNER_API ClientBuilder {
public:
    using ResponseVerifyFn = burner::net::ResponseVerifyFn;

    ClientBuilder& WithResponseVerifier(ResponseVerifyFn verifier) {
        m_config.response_verifier = std::move(verifier);
        return *this;
    }

    ClientBuilder& WithUserAgent(std::string user_agent);
    ClientBuilder& WithVerifyPeer(bool enabled);
    ClientBuilder& WithVerifyHost(bool enabled);
    ClientBuilder& WithUseNativeCa(bool enabled);
    // Trust only the supplied in-memory PEM CA bundle instead of system/file CAs.
    ClientBuilder& WithCaBundle(std::string_view pem);
    ClientBuilder& WithSystemProxy(bool enabled);
    ClientBuilder& WithMtlsProvider(detail::CompactCallable<bool(MtlsCredentials&)> provider);
    ClientBuilder& WithBearerTokenProvider(TokenProvider provider);
    ClientBuilder& WithRequestGuard(RequestGuard guard);
    ClientBuilder& WithLoopbackPeerRejection(bool enabled = true);
    ClientBuilder& WithConnectedPeerGuard(ConnectedPeerGuard guard);
    ClientBuilder& WithTransferCancellation(TransferCancellation cancellation);
    ClientBuilder& WithCompressedResponses(bool enabled = true);
    ClientBuilder& WithGlobalMaxBodyLimit(std::size_t max_body_bytes);
    ClientBuilder& AllowUnlimitedResponseBody(bool allowed = true);
    ClientBuilder& WithCurlModuleName(std::string name);
    ClientBuilder& WithCasualDefaults();
    ClientBuilder& AllowSystemDns(bool fallback_allowed = true);
    ClientBuilder& WithDnsFallback(
        DnsMode mode,
        std::string value,
        std::string name = {},
        std::string bootstrap_resolve_entry = {});
    ClientBuilder& WithPinnedKey(std::string pin);
    ClientBuilder& WithStackIsolation(bool enabled);

    struct ClientBuildResult {
        std::unique_ptr<FluentClient<CurlHttpClient>> client;
        ErrorCode error = ErrorCode::None;

        [[nodiscard]] bool Ok() const { return client != nullptr; }
    };

    ClientBuilder();
    explicit ClientBuilder(ClientProfile profile);

    [[nodiscard]] ClientBuildResult Build();

private:
    ClientConfig m_config;
    DnsFallbackPolicy m_default_dns_fallback;
    ClientProfile m_profile = ClientProfile::Standard;
    bool m_custom_dns_fallback = false;
    bool m_system_dns_explicit = false;
};

} // namespace burner::net
