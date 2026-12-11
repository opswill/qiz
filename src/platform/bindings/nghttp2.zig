// Narrow nghttp2 C bindings for the DoH2 client.
pub const Session = opaque {};
pub const SessionCallbacks = opaque {};
pub const Option = opaque {};
pub const SSize = isize;

pub const Nv = extern struct {
    name: [*]u8,
    value: [*]u8,
    namelen: usize,
    valuelen: usize,
    flags: u8,
};

pub const DataSource = extern union {
    fd: c_int,
    ptr: ?*anyopaque,
};

pub const DataProvider = extern struct {
    source: DataSource,
    read_callback: ?*const fn (?*Session, i32, [*]u8, usize, *u32, *DataSource, ?*anyopaque) callconv(.c) SSize,
};

pub const SettingsEntry = extern struct {
    settings_id: i32,
    value: u32,
};

pub const FrameHeader = extern struct {
    length: usize,
    stream_id: i32,
    type: u8,
    flags: u8,
    reserved: u8,
};

pub const NGHTTP2_HEADERS: u8 = 0x01;
pub const NGHTTP2_ERR_CALLBACK_FAILURE: c_int = -902;

// Models only the common frame header prefix for pointer access in callbacks;
// never copy `Frame` by value.
pub const Frame = extern union {
    hd: FrameHeader,
};

pub extern fn nghttp2_session_callbacks_new(callbacks_ptr: *?*SessionCallbacks) c_int;
pub extern fn nghttp2_session_callbacks_del(callbacks: ?*SessionCallbacks) void;
pub extern fn nghttp2_session_callbacks_set_on_header_callback(cbs: ?*SessionCallbacks, cb: ?*const fn (?*Session, ?*const Frame, [*]const u8, usize, [*]const u8, usize, u8, ?*anyopaque) callconv(.c) c_int) void;
pub extern fn nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs: ?*SessionCallbacks, cb: ?*const fn (?*Session, u8, i32, [*]const u8, usize, ?*anyopaque) callconv(.c) c_int) void;
pub extern fn nghttp2_session_callbacks_set_on_stream_close_callback(cbs: ?*SessionCallbacks, cb: ?*const fn (?*Session, i32, u32, ?*anyopaque) callconv(.c) c_int) void;
pub extern fn nghttp2_option_new(option_ptr: *?*Option) c_int;
pub extern fn nghttp2_option_del(option: ?*Option) void;
pub extern fn nghttp2_session_client_new2(session_ptr: *?*Session, callbacks: ?*const SessionCallbacks, user_data: ?*anyopaque, option: ?*const Option) c_int;
pub extern fn nghttp2_session_del(session: ?*Session) void;
pub extern fn nghttp2_submit_settings(session: ?*Session, flags: u8, iv: ?[*]const SettingsEntry, niv: usize) c_int;
pub extern fn nghttp2_submit_request2(session: ?*Session, pri_spec: ?*const anyopaque, nva: [*]const Nv, nvlen: usize, data_prd: ?*const DataProvider, stream_user_data: ?*anyopaque) i32;
pub extern fn nghttp2_session_mem_send2(session: ?*Session, data_ptr: *?[*]const u8) SSize;
pub extern fn nghttp2_session_mem_recv2(session: ?*Session, in: [*]const u8, inlen: usize) SSize;
pub extern fn nghttp2_session_want_read(session: ?*Session) c_int;
pub extern fn nghttp2_session_want_write(session: ?*Session) c_int;
pub extern fn nghttp2_session_check_request_allowed(session: ?*Session) c_int;
pub extern fn nghttp2_session_get_stream_user_data(session: ?*Session, stream_id: i32) ?*anyopaque;
