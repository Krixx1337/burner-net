# BurnerNet v1.3 Usage Best Practices

## Standard and Hardened

Standard suits ordinary HTTP traffic. Hardened suits auth, licensing, signed
configuration, and other hostile-host paths.

```cpp
auto utility = burner::net::ClientBuilder()
    .WithCasualDefaults()
    .Build();
```

Hardened requires TLS peer/host verification, stack isolation, DoH-first DNS,
and an application response verifier:

```cpp
using namespace burner::net;

auto secure = ClientBuilder(ClientProfile::Hardened)
    .WithDnsFallback(
        DnsMode::Doh,
        "https://resolver.example/dns-query",
        "Primary DoH",
        "resolver.example:443:192.0.2.53")
    .AllowSystemDns(true)
    .WithResponseVerifier(
        [](const HttpRequest&, const HttpResponseView& response) {
            return VerificationResult{
                VerifySignedResponse(response)
                    ? ErrorCode::None
                    : ErrorCode::SigMismatch};
        })
    .Build();
```

`WithPinnedKey(...)` remains optional for endpoints whose applications control
key rotation. Avoid pinning CDN-managed endpoints such as Cloudflare unless the
deployment has an explicit, tested overlap-and-rotation process. Hardened
rejects redirects before providers or networking run.

## Narrow callbacks

```cpp
auto client = burner::net::ClientBuilder()
    .WithRequestGuard([](const burner::net::HttpRequest& request) {
        return request.url.starts_with("https://");
    })
    .WithLoopbackPeerRejection()
    .WithConnectedPeerGuard([](const burner::net::ConnectedPeer& peer) {
        return peer.remote_port == 443;
    })
    .WithTransferCancellation([](const burner::net::TransferProgress&) {
        return !ApplicationIsShuttingDown();
    })
    .Build();
```

- Request guard runs once on caller thread before any provider or socket effect.
- Credential providers run once per physical attempt on transport thread.
- Built-in loopback rejection runs after TLS and before a custom peer guard.
- Connected-peer guard runs after TLS, before HTTP bytes, on transport thread.
- Transfer cancellation may run many times on transport thread, also while a
  DoH lookup waits for its resolver. Keep it cheap: it runs about every 100 ms
  while the network is idle.
- Response verifier runs once on caller thread after isolated worker joins.

Callbacks are client-owned. Do not retain callback-scoped views. Synchronize
captured external state. Do not call one client concurrently from multiple
threads.

`WithLoopbackPeerRejection()` is opt-in in both profiles. It rejects IPv4
`127.0.0.0/8`, IPv6 `::1`, mapped/compatible loopback forms, and invalid peer
identity. It does not reject LAN/private ranges. Because libcurl's prereq phase
runs after TLS, this prevents HTTP credentials, headers, and body from reaching
loopback; it does not prevent the TCP/TLS or mTLS handshake. True pre-connect
address enforcement remains deferred to v2.

## Compressed responses

`WithCompressedResponses()` is opt-in in both profiles. It sends
`Accept-Encoding` with every encoding the loaded libcurl decodes (gzip and
deflate with zlib). libcurl decodes before BurnerNet sees the body, so the
response body, body limits, chunk callbacks, and the response verifier all
work on the decoded bytes; `TransferProgress` counts the bytes as received.
Use it for large text replies on slow links. Leave it off for file downloads:
some servers label `.gz` files `Content-Encoding: gzip`, and the body would
arrive unpacked.

## Short-lived secrets

```cpp
auto client = burner::net::ClientBuilder()
    .WithMtlsProvider([](burner::net::MtlsCredentials& out) {
        out.enabled = true;
        out.cert_pem = LoadCertificate();
        out.key_pem = LoadPrivateKey();
        return !out.cert_pem.empty() && !out.key_pem.empty();
    })
    .WithBearerTokenProvider([](burner::net::DarkString& out) {
        out = LoadToken();
        return !out.empty();
    })
    .Build();
```

Persistent mTLS configuration was removed. Prefer disposable clients: build,
send a small burst, destroy.

## Verification and publication

`VerificationStatus` is sole verification truth:

```cpp
const auto response = client.client->Get(url).Send();
if (!response.TransportOk()) {
    HandleTransportFailure(response.transport_error);
} else if (!response.WasResponseVerified()) {
    HandleVerificationFailure(response.verification_error);
} else {
    Consume(response.body);
}
```

Verifier failure wipes body, headers, telemetry, and DNS-strategy details before
return. `OnChunkReceived(...)` cannot be combined with response verification
because streamed bytes are published immediately.

## Redirects, retry, and DNS fallback

- Hardened redirects are unsupported in v1.3.
- Standard rejects redirects when a bearer provider, mTLS provider, response
  verifier, request guard, custom header set (request or client defaults), or
  request body is present. curl follows redirects internally without re-running
  destination policy, so only bare requests follow them.
- An empty per-request DNS strategy list inherits the client defaults; use
  `DisableDnsFallback()` on the builder (or `use_client_defaults = false` on
  a raw request) for an explicit no-fallback policy.
- Hardened send-time policy requires at least one valid HTTPS DoH strategy;
  system DNS is accepted only as a trailing fallback after every DoH entry.
  Malformed DoH URLs are rejected before any network activity on every profile.
- Response bodies are capped by an 8 MiB global default
  (`kDefaultGlobalMaxBodyBytes`); the stricter of the per-request and global
  limits wins. Opt into unlimited buffering explicitly with
  `WithGlobalMaxBodyLimit(0)` or `AllowUnlimitedResponseBody()`, and prefer
  `OnChunkReceived(...)` streaming for large payloads.
- DNS fallback replays only resolution/connect failures known to occur before
  the request was sent. A timeout counts as a resolution failure only when curl
  reports that the name never resolved and no connection opened, as when a DoH
  resolver drops packets; each such resolver can use the whole connect timeout
  before the next strategy runs. Automatic retry skips a resolver that has
  already timed out, so one send waits at most about one timeout per strategy. Any other timeout never triggers another DNS strategy.
  Without DNS fallback a resolve timeout is reported as `TimedOut`.
- `ConnectSetupFailed` means the name resolved but TCP or TLS setup timed out,
  or its socket broke, before the request was sent. A TLS handshake that fails
  any other way stays `CurlGeneric`. It never moves to another DNS strategy.
  `RequestBuilder::WithConnectRetry(attempts, seconds)` tries that strategy
  again with a longer connect timeout, for any method, because nothing was
  sent. Keep the plain connect timeout short: it also bounds a resolver that
  does not answer. Telemetry records how far the last attempt got, also on
  failures.
- Automatic retry replays only idempotent methods (GET, PUT, DELETE) unless
  `RetryPolicy::allow_non_idempotent_replay` is set, and never replays
  streamed uploads (no rewind contract). Total transport attempts per send are
  bounded (retry attempts x DNS strategies, capped).
- Security and callback failures are terminal.
- System DNS fallback must be explicit and follows DoH in Hardened.

## Bootstrap

```cpp
burner::net::BootstrapConfig boot{};
boot.link_mode = burner::net::LinkMode::Dynamic;
boot.dependency_directory = runtime_dir;
boot.dependency_dlls = {
    L"libcurl.dll",
    L"libssl-3-x64.dll",
    L"libcrypto-3-x64.dll",
    L"zlib1.dll",
};
boot.dependency_directory_guard =
    [](const std::filesystem::path& canonical_dir) {
        return IsApprovedRuntimeDirectory(canonical_dir);
    };
boot.integrity_provider =
    [](const std::filesystem::path& path, const std::wstring& basename) {
        return VerifyPackagedDependency(path, basename);
    };
```

With hardened imports, use a dedicated directory containing no unlisted DLLs.
The integrity provider and complete DLL manifest are mandatory. BurnerNet locks
and verifies every listed DLL before loading any one of them. Lookup is limited
to the package directory and System32. In normal-import builds the provider
remains optional; when present, `false` and exceptions fail closed.

Process-global allocator hooks are an optional build capability. Enable
`BURNERNET_MAXIMUM_GHOST=1` only when callback owners may remain loaded until
process exit. Call `InitializeNetworkingRuntime` early to attempt installation.
Prior host initialization leaves hooks disabled but does not block clients.

## v1.3 migration

| Removed or renamed | v1.3 replacement |
| --- | --- |
| `WithSecurityPolicy(...)` | narrow phase callback(s) |
| `WithPreFlight(...)` | `WithRequestGuard(...)` |
| `WithTransportCheck(...)` | `WithConnectedPeerGuard(...)` |
| `WithHeartbeat(...)` | `WithTransferCancellation(...)` |
| environment/tamper/observer callbacks | consumer application logic |
| `WithMtls(MtlsCredentials)` | `WithMtlsProvider(...)` |
| verifier `bool` plus `ErrorCode*` | `VerificationResult` |
| `HttpResponse::verified` | `WasResponseVerified()` / `verification_status` |
| bootstrap `SecurityPolicy` | `dependency_directory_guard` |
| `DependencyIntegrityPolicy` switches | direct `integrity_provider` |
| `install_global_allocator_hooks` | build with `BURNERNET_MAXIMUM_GHOST=1` |

No deprecated aliases remain. This avoids duplicate authority and makes v2
migration cleaner.

## Security posture

Keep audit logging, debugger response, telemetry interpretation, and process
actions in the consumer. Keep response cryptography application-owned. Make
runtime behavior depend on verified server-provided data rather than a patchable
local success flag.
