// Thread start barrier for synchronized benchmark workers.
const std = @import("std");

pub const StartGate = struct {
    mutex: std.Io.Mutex = .init,
    coord_cond: std.Io.Condition = .init,
    workers_cond: std.Io.Condition = .init,
    ready: usize = 0,
    started: bool = false,
    aborted: bool = false,
    start: std.Io.Clock.Timestamp = undefined,

    pub fn readyAndWait(self: *StartGate, io: std.Io) !std.Io.Clock.Timestamp {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.ready += 1;
        self.coord_cond.signal(io);
        while (!self.started and !self.aborted) {
            self.workers_cond.waitUncancelable(io, &self.mutex);
        }
        if (self.aborted) return error.BenchStartAborted;
        return self.start;
    }

    pub fn readyFailed(self: *StartGate, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        self.ready += 1;
        self.aborted = true;
        self.coord_cond.signal(io);
        self.workers_cond.broadcast(io);
        self.mutex.unlock(io);
    }

    pub fn startWhenReady(self: *StartGate, io: std.Io, count: usize) !std.Io.Clock.Timestamp {
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        errdefer {
            self.aborted = true;
            self.workers_cond.broadcast(io);
        }
        while (self.ready < count and !self.aborted) {
            try self.coord_cond.wait(io, &self.mutex);
        }
        if (self.aborted) return error.BenchStartAborted;
        self.start = std.Io.Clock.Timestamp.now(io, .awake);
        self.started = true;
        self.workers_cond.broadcast(io);
        return self.start;
    }

    pub fn abort(self: *StartGate, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        self.aborted = true;
        self.coord_cond.signal(io);
        self.workers_cond.broadcast(io);
        self.mutex.unlock(io);
    }
};
