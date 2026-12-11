// BoringSSL, nghttp2, ngtcp2, and nghttp3 headers translated for offline TLS/DoH/DoQ/DoH3 integration tests.
#pragma once

#include "ws2def_compat.h"
#include "boringssl_shim.h"
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <nghttp2/nghttp2.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp3/nghttp3.h>
