// Narrow BoringSSL and ngtcp2 crypto C bindings for QUIC.
const c = @import("c_quic");
const base = @import("boringssl.zig");

pub const SSL_CTX = c.SSL_CTX;
pub const SSL = c.SSL;
pub const SSL_METHOD = c.SSL_METHOD;
pub const SSL_CIPHER = base.SSL_CIPHER;
pub const X509 = base.X509;
pub const X509_NAME = base.X509_NAME;
pub const X509_EXTENSION = base.X509_EXTENSION;
pub const X509_STORE = base.X509_STORE;
pub const X509_VERIFY_PARAM = base.X509_VERIFY_PARAM;
pub const ASN1_TIME = base.ASN1_TIME;
pub const BIO = base.BIO;
pub const BIO_METHOD = base.BIO_METHOD;

pub const SSL_VERIFY_NONE = base.SSL_VERIFY_NONE;
pub const SSL_VERIFY_PEER = base.SSL_VERIFY_PEER;
pub const X509_CHECK_FLAG_NEVER_CHECK_SUBJECT = base.X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
pub const NID_subject_alt_name = base.NID_subject_alt_name;
pub const XN_FLAG_READABLE_UTF8 = base.XN_FLAG_READABLE_UTF8;

pub const ERR_clear_error = base.ERR_clear_error;
pub const X509_VERIFY_PARAM_set1_ip_asc = base.X509_VERIFY_PARAM_set1_ip_asc;
pub const d2i_X509 = base.d2i_X509;
pub const X509_STORE_add_cert = base.X509_STORE_add_cert;
pub const X509_free = base.X509_free;
pub const SSL_CIPHER_standard_name = base.SSL_CIPHER_standard_name;
pub const X509_get_subject_name = base.X509_get_subject_name;
pub const X509_get_issuer_name = base.X509_get_issuer_name;
pub const X509_NAME_print_ex = base.X509_NAME_print_ex;
pub const X509_get0_notAfter = base.X509_get0_notAfter;
pub const X509_get_ext_by_NID = base.X509_get_ext_by_NID;
pub const X509_get_ext = base.X509_get_ext;
pub const X509V3_EXT_print = base.X509V3_EXT_print;
pub const ASN1_TIME_print = base.ASN1_TIME_print;
pub const BIO_s_mem = base.BIO_s_mem;
pub const BIO_new = base.BIO_new;
pub const BIO_free = base.BIO_free;
pub const BIO_mem_contents = base.BIO_mem_contents;

// Redeclared against c_quic's distinct nominal SSL/SSL_CTX opaque types required by ngtcp2_crypto_boringssl.
pub extern fn TLS_method() ?*const SSL_METHOD;
pub extern fn SSL_CTX_new(method: ?*const SSL_METHOD) ?*SSL_CTX;
pub extern fn SSL_CTX_free(ctx: ?*SSL_CTX) void;
pub extern fn SSL_CTX_set_verify(ctx: ?*SSL_CTX, mode: c_int, callback: ?*anyopaque) void;
pub extern fn SSL_CTX_load_verify_locations(ctx: ?*SSL_CTX, ca_file: ?[*:0]const u8, ca_path: ?[*:0]const u8) c_int;
pub extern fn SSL_new(ctx: ?*SSL_CTX) ?*SSL;
pub extern fn SSL_free(ssl: ?*SSL) void;
pub extern fn SSL_set_connect_state(ssl: ?*SSL) void;
pub extern fn SSL_set_tlsext_host_name(ssl: ?*SSL, name: [*:0]const u8) c_int;
pub extern fn SSL_set1_host(ssl: ?*SSL, name: [*:0]const u8) c_int;
pub extern fn SSL_set_hostflags(ssl: ?*SSL, flags: c_uint) void;
pub extern fn SSL_get0_param(ssl: ?*SSL) ?*X509_VERIFY_PARAM;
pub extern fn SSL_set_alpn_protos(ssl: ?*SSL, protos: [*]const u8, protos_len: usize) c_int;
pub extern fn SSL_get0_alpn_selected(ssl: ?*const SSL, data: *?[*]const u8, len: *c_uint) void;
pub extern fn SSL_version(ssl: ?*const SSL) c_int;
pub extern fn SSL_get_current_cipher(ssl: ?*const SSL) ?*const SSL_CIPHER;
pub extern fn SSL_get_peer_certificate(ssl: ?*const SSL) ?*X509;
pub extern fn SSL_CTX_get_cert_store(ctx: ?*const SSL_CTX) ?*X509_STORE;

pub const SSL_set_app_data = c.SSL_set_app_data;
