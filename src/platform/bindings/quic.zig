// Narrow ngtcp2 and nghttp3 C binding facade for QUIC protocols.
pub const raw = @import("c_quic");

comptime {
    if (raw.NGTCP2_TRANSPORT_PARAMS_VERSION != 1) {
        @compileError("Expected NGTCP2_TRANSPORT_PARAMS_VERSION == 1");
    }
    if (@sizeOf(raw.ngtcp2_transport_params) == 0) {
        @compileError("ngtcp2_transport_params must translate as a complete struct on every target");
    }
}
