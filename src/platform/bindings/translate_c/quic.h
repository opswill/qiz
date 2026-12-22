// Umbrella C header for translating ngtcp2 and nghttp3 bindings via Zig translate-c.
#pragma once

#include "ws2def_compat.h"
#include "boringssl_shim.h"
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#include <nghttp3/nghttp3.h>
