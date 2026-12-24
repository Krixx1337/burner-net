#pragma once

#include "burner/net/detail/pointer_mangling.h"

#include <curl/curl.h>

#if !CURL_AT_LEAST_VERSION(7, 87, 0)
#error "BurnerNet requires libcurl >= 7.87.0"
#endif

namespace burner::net {

using CurlEasyInitFn = CURL* (*)();
using CurlEasyCleanupFn = void (*)(CURL*);
using CurlEasyResetFn = void (*)(CURL*);
using CurlEasySetoptFn = CURLcode (*)(CURL*, CURLoption, ...);
using CurlEasyPerformFn = CURLcode (*)(CURL*);
using CurlEasyGetinfoFn = CURLcode (*)(CURL*, CURLINFO, ...);
using CurlSlistAppendFn = curl_slist* (*)(curl_slist*, const char*);
using CurlSlistFreeAllFn = void (*)(curl_slist*);
using CurlEasyStrerrorFn = const char* (*)(CURLcode);
using CurlMultiInitFn = CURLM* (*)();
using CurlMultiCleanupFn = CURLMcode (*)(CURLM*);
using CurlMultiAddHandleFn = CURLMcode (*)(CURLM*, CURL*);
using CurlMultiRemoveHandleFn = CURLMcode (*)(CURLM*, CURL*);
using CurlMultiPerformFn = CURLMcode (*)(CURLM*, int*);
using CurlMultiPollFn = CURLMcode (*)(CURLM*, curl_waitfd*, unsigned int, int, int*);
using CurlMultiInfoReadFn = CURLMsg* (*)(CURLM*, int*);

// Callback types required by curl_global_init_mem.
using CurlMallocCallback  = void* (*)(size_t size);
using CurlFreeCallback    = void  (*)(void* ptr);
using CurlReallocCallback = void* (*)(void* ptr, size_t size);
using CurlStrdupCallback  = char* (*)(const char* str);
using CurlCallocCallback  = void* (*)(size_t nmemb, size_t size);

using CurlGlobalInitMemFn = CURLcode (*)(long flags,
    CurlMallocCallback m,
    CurlFreeCallback   f,
    CurlReallocCallback r,
    CurlStrdupCallback  s,
    CurlCallocCallback  c);
using CurlGlobalSslSetFn = CURLsslset (*)(
    curl_sslbackend id,
    const char* name,
    const curl_ssl_backend*** available);

struct CurlApi {
    EncodedPointer<CurlEasyInitFn> easy_init = nullptr;
    EncodedPointer<CurlEasyCleanupFn> easy_cleanup = nullptr;
    EncodedPointer<CurlEasyResetFn> easy_reset = nullptr;
    EncodedPointer<CurlEasySetoptFn> easy_setopt = nullptr;
    EncodedPointer<CurlEasyPerformFn> easy_perform = nullptr;
    EncodedPointer<CurlEasyGetinfoFn> easy_getinfo = nullptr;
    EncodedPointer<CurlSlistAppendFn> slist_append = nullptr;
    EncodedPointer<CurlSlistFreeAllFn> slist_free_all = nullptr;
    EncodedPointer<CurlEasyStrerrorFn> easy_strerror = nullptr;
    EncodedPointer<CurlMultiInitFn> multi_init = nullptr;
    EncodedPointer<CurlMultiCleanupFn> multi_cleanup = nullptr;
    EncodedPointer<CurlMultiAddHandleFn> multi_add_handle = nullptr;
    EncodedPointer<CurlMultiRemoveHandleFn> multi_remove_handle = nullptr;
    EncodedPointer<CurlMultiPerformFn> multi_perform = nullptr;
    EncodedPointer<CurlMultiPollFn> multi_poll = nullptr;
    EncodedPointer<CurlMultiInfoReadFn> multi_info_read = nullptr;
    EncodedPointer<CurlGlobalInitMemFn> global_init_mem = nullptr;
    EncodedPointer<CurlGlobalSslSetFn> global_sslset = nullptr;
};

} // namespace burner::net
