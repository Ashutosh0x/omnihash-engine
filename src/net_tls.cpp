#include "omnihash_bridge.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
  #define WIN32_LEAN_AND_MEAN
  #define NOMINMAX
  #define SECURITY_WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <winhttp.h>
  #include <security.h>
  #include <schnlsp.h>
#endif

// ============================================================================
// OS-VERIFIED HTTPS CLIENT (WinHTTP with full strict TLS certificate checks)
// ============================================================================
extern "C" bool omnihash_https_get_with_proxy(
    const char* host,
    uint16_t port,
    const char* path,
    const char* proxy_url,
    char* out_buf,
    uint32_t out_cap,
    uint32_t* out_len,
    int32_t* out_status
) {
    if (out_len) *out_len = 0;
    if (out_status) *out_status = 0;
    if (!host || !path || !out_buf || out_cap == 0) return false;

#ifdef _WIN32
    auto to_wide = [](const char* s) -> std::wstring {
        if (!s) return L"";
        int needed = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
        if (needed <= 0) return L"";
        std::wstring w(static_cast<size_t>(needed), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s, -1, &w[0], needed);
        if (!w.empty() && w.back() == L'\0') w.pop_back();
        return w;
    };

    std::wstring w_host = to_wide(host);
    std::wstring w_path = to_wide(path);
    const bool use_proxy = proxy_url && proxy_url[0] != '\0';
    std::wstring w_proxy = to_wide(proxy_url);

    HINTERNET hSession = WinHttpOpen(
        L"OmniHash-Engine/0.6",
        use_proxy ? WINHTTP_ACCESS_TYPE_NAMED_PROXY : WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        use_proxy ? w_proxy.c_str() : WINHTTP_NO_PROXY_NAME,
        use_proxy ? L"<local>" : WINHTTP_NO_PROXY_BYPASS,
        0
    );
    if (!hSession) return false;

    WinHttpSetTimeouts(hSession, 4000, 4000, 5000, 6000);

    HINTERNET hConnect = WinHttpConnect(hSession, w_host.c_str(), port, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return false;
    }

    // Strict TLS enabled (WINHTTP_FLAG_SECURE without disabling cert revocation/validation)
    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        L"GET",
        w_path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return false;
    }

    BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (ok) {
        ok = WinHttpReceiveResponse(hRequest, nullptr);
    }

    DWORD status_code = 0;
    DWORD status_sz = sizeof(status_code);
    if (ok && WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &status_code,
            &status_sz,
            WINHTTP_NO_HEADER_INDEX
        )) {
        if (out_status) *out_status = static_cast<int32_t>(status_code);
    }

    uint32_t total = 0;
    if (ok) {
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            DWORD to_read = (total + avail < out_cap - 1) ? avail : (out_cap - 1 - total);
            if (to_read == 0) break;
            DWORD read_bytes = 0;
            if (!WinHttpReadData(hRequest, out_buf + total, to_read, &read_bytes) || read_bytes == 0) {
                break;
            }
            total += read_bytes;
        }
    }
    out_buf[total] = '\0';
    if (out_len) *out_len = total;

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok && status_code >= 200 && status_code < 400;
#else
    (void)port;
    (void)proxy_url;
    return false;
#endif
}

extern "C" bool omnihash_https_get(
    const char* host,
    uint16_t port,
    const char* path,
    char* out_buf,
    uint32_t out_cap,
    uint32_t* out_len,
    int32_t* out_status
) {
    return omnihash_https_get_with_proxy(
        host, port, path, nullptr, out_buf, out_cap, out_len, out_status
    );
}

// ============================================================================
// OS-VERIFIED SCHANNEL TCP+TLS STREAM CLIENT (Strict Server Cert Validation)
// ============================================================================
#ifdef _WIN32
namespace {

struct TlsSession {
    SOCKET sock = INVALID_SOCKET;
    CredHandle cred{};
    CtxtHandle ctxt{};
    bool has_cred = false;
    bool has_ctxt = false;
    SecPkgContext_StreamSizes sizes{};
    std::vector<uint8_t> enc_in_buf;
    std::vector<uint8_t> dec_out_buf;
};

void set_err(int32_t* out_err, char* err_buf, uint32_t err_cap, int32_t code, const char* msg) {
    if (out_err) *out_err = code;
    if (err_buf && err_cap > 0) {
        std::snprintf(err_buf, err_cap, "%s", msg);
    }
}

bool send_all_raw(SOCKET s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int r = send(s, reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
        if (r <= 0) return false;
        sent += static_cast<size_t>(r);
    }
    return true;
}

bool perform_schannel_handshake(TlsSession* sess, const char* host, int32_t* out_err, char* err_buf, uint32_t err_cap) {
    SCHANNEL_CRED sch_cred{};
    sch_cred.dwVersion = SCHANNEL_CRED_VERSION;
    sch_cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;

    SECURITY_STATUS st = AcquireCredentialsHandleA(
        nullptr,
        const_cast<LPSTR>(UNISP_NAME_A),
        SECPKG_CRED_OUTBOUND,
        nullptr,
        &sch_cred,
        nullptr,
        nullptr,
        &sess->cred,
        nullptr
    );
    if (st != SEC_E_OK) {
        set_err(out_err, err_buf, err_cap, st, "AcquireCredentialsHandleA failed");
        return false;
    }
    sess->has_cred = true;

    // Strict OS certificate verification: ISC_REQ_USE_SUPPLIED_CREDS without MANUAL_CRED_VALIDATION
    DWORD req_flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                      ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                      ISC_REQ_STREAM;
    DWORD out_flags = 0;

    SecBuffer out_sec[1]{};
    out_sec[0].BufferType = SECBUFFER_TOKEN;
    SecBufferDesc out_desc{ SECBUFFER_VERSION, 1, out_sec };

    st = InitializeSecurityContextA(
        &sess->cred,
        nullptr,
        const_cast<LPSTR>(host),
        req_flags,
        0,
        SECURITY_NATIVE_DREP,
        nullptr,
        0,
        &sess->ctxt,
        &out_desc,
        &out_flags,
        nullptr
    );

    if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_OK) {
        set_err(out_err, err_buf, err_cap, st, "Initial InitializeSecurityContextA failed");
        return false;
    }
    sess->has_ctxt = true;

    if (out_sec[0].cbBuffer > 0 && out_sec[0].pvBuffer) {
        bool ok = send_all_raw(sess->sock, static_cast<uint8_t*>(out_sec[0].pvBuffer), out_sec[0].cbBuffer);
        FreeContextBuffer(out_sec[0].pvBuffer);
        if (!ok) {
            set_err(out_err, err_buf, err_cap, -1, "Failed to send TLS ClientHello");
            return false;
        }
    }

    std::vector<uint8_t> hs_buf;
    char tmp[8192];

    while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
        if (st == SEC_E_INCOMPLETE_MESSAGE || hs_buf.empty()) {
            int n = recv(sess->sock, tmp, sizeof(tmp), 0);
            if (n <= 0) {
                set_err(out_err, err_buf, err_cap, -2, "Socket closed during TLS handshake");
                return false;
            }
            hs_buf.insert(hs_buf.end(), tmp, tmp + n);
        }

        SecBuffer in_sec[2]{};
        in_sec[0].pvBuffer = hs_buf.data();
        in_sec[0].cbBuffer = static_cast<unsigned long>(hs_buf.size());
        in_sec[0].BufferType = SECBUFFER_TOKEN;
        in_sec[1].BufferType = SECBUFFER_EMPTY;
        SecBufferDesc in_desc{ SECBUFFER_VERSION, 2, in_sec };

        SecBuffer loop_out[1]{};
        loop_out[0].BufferType = SECBUFFER_TOKEN;
        SecBufferDesc loop_out_desc{ SECBUFFER_VERSION, 1, loop_out };

        st = InitializeSecurityContextA(
            &sess->cred,
            &sess->ctxt,
            const_cast<LPSTR>(host),
            req_flags,
            0,
            SECURITY_NATIVE_DREP,
            &in_desc,
            0,
            nullptr,
            &loop_out_desc,
            &out_flags,
            nullptr
        );

        if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED || (FAILED(st) && (out_flags & ISC_RET_EXTENDED_ERROR))) {
            if (loop_out[0].cbBuffer > 0 && loop_out[0].pvBuffer) {
                bool ok = send_all_raw(sess->sock, static_cast<uint8_t*>(loop_out[0].pvBuffer), loop_out[0].cbBuffer);
                FreeContextBuffer(loop_out[0].pvBuffer);
                if (!ok) {
                    set_err(out_err, err_buf, err_cap, -3, "Failed to send TLS handshake flight");
                    return false;
                }
            }
        }

        if (st == SEC_E_INCOMPLETE_MESSAGE) {
            continue;
        }
        if (FAILED(st)) {
            set_err(out_err, err_buf, err_cap, st, "TLS handshake or server certificate verification failed");
            return false;
        }

        if (in_sec[1].BufferType == SECBUFFER_EXTRA && in_sec[1].cbBuffer > 0) {
            size_t extra = in_sec[1].cbBuffer;
            hs_buf.erase(hs_buf.begin(), hs_buf.end() - static_cast<ptrdiff_t>(extra));
        } else {
            hs_buf.clear();
        }
    }

    if (!hs_buf.empty()) {
        sess->enc_in_buf = std::move(hs_buf);
    }

    st = QueryContextAttributesA(&sess->ctxt, SECPKG_ATTR_STREAM_SIZES, &sess->sizes);
    if (st != SEC_E_OK) {
        set_err(out_err, err_buf, err_cap, st, "QueryContextAttributesA(STREAM_SIZES) failed");
        return false;
    }
    return true;
}

} // namespace
#endif

extern "C" void* omnihash_tls_connect(const char* host, uint16_t port, int32_t* out_err, char* err_buf, uint32_t err_cap) {
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        set_err(out_err, err_buf, err_cap, -10, "WSAStartup failed");
        return nullptr;
    }

    char port_str[16]{};
    std::snprintf(port_str, sizeof(port_str), "%u", static_cast<unsigned>(port));

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        set_err(out_err, err_buf, err_cap, -11, "DNS resolution failed");
        return nullptr;
    }

    SOCKET s = INVALID_SOCKET;
    for (addrinfo* p = res; p; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        DWORD timeout_ms = 10000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
        if (connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            break;
        }
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (s == INVALID_SOCKET) {
        set_err(out_err, err_buf, err_cap, -12, "TCP connect failed");
        return nullptr;
    }

    auto* sess = new TlsSession();
    sess->sock = s;

    if (!perform_schannel_handshake(sess, host, out_err, err_buf, err_cap)) {
        omnihash_tls_close(sess);
        return nullptr;
    }
    if (out_err) *out_err = 0;
    return sess;
#else
    set_err(out_err, err_buf, err_cap, -99, "TLS socket implemented via Windows SChannel only");
    (void)host; (void)port;
    return nullptr;
#endif
}

extern "C" int32_t omnihash_tls_send(void* handle, const uint8_t* data, uint32_t len) {
#ifdef _WIN32
    if (!handle || !data || len == 0) return -1;
    auto* sess = static_cast<TlsSession*>(handle);

    uint32_t total_sent = 0;
    while (total_sent < len) {
        uint32_t chunk = std::min<uint32_t>(len - total_sent, sess->sizes.cbMaximumMessage);
        std::vector<uint8_t> buf(sess->sizes.cbHeader + chunk + sess->sizes.cbTrailer);
        std::memcpy(buf.data() + sess->sizes.cbHeader, data + total_sent, chunk);

        SecBuffer bufs[4]{};
        bufs[0].pvBuffer = buf.data();
        bufs[0].cbBuffer = sess->sizes.cbHeader;
        bufs[0].BufferType = SECBUFFER_STREAM_HEADER;

        bufs[1].pvBuffer = buf.data() + sess->sizes.cbHeader;
        bufs[1].cbBuffer = chunk;
        bufs[1].BufferType = SECBUFFER_DATA;

        bufs[2].pvBuffer = buf.data() + sess->sizes.cbHeader + chunk;
        bufs[2].cbBuffer = sess->sizes.cbTrailer;
        bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;

        bufs[3].BufferType = SECBUFFER_EMPTY;

        SecBufferDesc desc{ SECBUFFER_VERSION, 4, bufs };
        SECURITY_STATUS st = EncryptMessage(&sess->ctxt, 0, &desc, 0);
        if (st != SEC_E_OK) return -2;

        size_t total_enc = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
        if (!send_all_raw(sess->sock, buf.data(), total_enc)) return -3;
        total_sent += chunk;
    }
    return static_cast<int32_t>(total_sent);
#else
    (void)handle; (void)data; (void)len;
    return -1;
#endif
}

extern "C" int32_t omnihash_tls_poll_readable(void* handle, uint32_t timeout_ms) {
#ifdef _WIN32
    if (!handle) return -1;
    auto* sess = static_cast<TlsSession*>(handle);
    if (!sess->dec_out_buf.empty() || !sess->enc_in_buf.empty()) {
        return 1;
    }
    WSAPOLLFD pfd{};
    pfd.fd = sess->sock;
    pfd.events = POLLRDNORM;
    int r = WSAPoll(&pfd, 1, static_cast<INT>(timeout_ms));
    if (r < 0) return -1;
    if (r == 0) return 0;
    return ((pfd.revents & (POLLRDNORM | POLLHUP | POLLERR)) != 0) ? 1 : 0;
#else
    (void)handle;
    (void)timeout_ms;
    return -1;
#endif
}

extern "C" int32_t omnihash_tls_recv(void* handle, uint8_t* out_buf, uint32_t cap) {
#ifdef _WIN32
    if (!handle || !out_buf || cap == 0) return -1;
    auto* sess = static_cast<TlsSession*>(handle);

    while (sess->dec_out_buf.empty()) {
        char net_tmp[8192];
        if (sess->enc_in_buf.empty()) {
            int n = recv(sess->sock, net_tmp, sizeof(net_tmp), 0);
            if (n <= 0) return n;
            sess->enc_in_buf.insert(sess->enc_in_buf.end(), net_tmp, net_tmp + n);
        }

        while (!sess->enc_in_buf.empty()) {
            SecBuffer bufs[4]{};
            bufs[0].pvBuffer = sess->enc_in_buf.data();
            bufs[0].cbBuffer = static_cast<unsigned long>(sess->enc_in_buf.size());
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[1].BufferType = SECBUFFER_EMPTY;
            bufs[2].BufferType = SECBUFFER_EMPTY;
            bufs[3].BufferType = SECBUFFER_EMPTY;

            SecBufferDesc desc{ SECBUFFER_VERSION, 4, bufs };
            SECURITY_STATUS st = DecryptMessage(&sess->ctxt, &desc, 0, nullptr);
            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                int n = recv(sess->sock, net_tmp, sizeof(net_tmp), 0);
                if (n <= 0) return -2;
                sess->enc_in_buf.insert(sess->enc_in_buf.end(), net_tmp, net_tmp + n);
                continue;
            }
            if (st == SEC_I_CONTEXT_EXPIRED) {
                return 0; // clean TLS close_notify
            }
            if (FAILED(st)) {
                return -3;
            }

            for (int i = 0; i < 4; ++i) {
                if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0) {
                    const auto* p = static_cast<const uint8_t*>(bufs[i].pvBuffer);
                    sess->dec_out_buf.insert(sess->dec_out_buf.end(), p, p + bufs[i].cbBuffer);
                }
            }

            bool has_extra = false;
            for (int i = 0; i < 4; ++i) {
                if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0) {
                    size_t extra = bufs[i].cbBuffer;
                    sess->enc_in_buf.erase(sess->enc_in_buf.begin(), sess->enc_in_buf.end() - static_cast<ptrdiff_t>(extra));
                    has_extra = true;
                    break;
                }
            }
            if (!has_extra) sess->enc_in_buf.clear();
            if (!sess->dec_out_buf.empty()) break;
        }
    }

    uint32_t take = std::min<uint32_t>(cap, static_cast<uint32_t>(sess->dec_out_buf.size()));
    std::memcpy(out_buf, sess->dec_out_buf.data(), take);
    sess->dec_out_buf.erase(sess->dec_out_buf.begin(), sess->dec_out_buf.begin() + static_cast<ptrdiff_t>(take));
    return static_cast<int32_t>(take);
#else
    (void)handle; (void)out_buf; (void)cap;
    return -1;
#endif
}

extern "C" void omnihash_tls_close(void* handle) {
#ifdef _WIN32
    if (!handle) return;
    auto* sess = static_cast<TlsSession*>(handle);
    if (sess->has_ctxt) DeleteSecurityContext(&sess->ctxt);
    if (sess->has_cred) FreeCredentialsHandle(&sess->cred);
    if (sess->sock != INVALID_SOCKET) closesocket(sess->sock);
    delete sess;
#else
    (void)handle;
#endif
}
