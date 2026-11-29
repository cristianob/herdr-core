#!/usr/bin/env bun
// Start the same remote PTY for each run:
//   stty raw -echo; printf HHREADY; tee /path/to/received-keys
// Pass its machine/tN address and the local core socket. Record the JSONL
// output and use the remote received-keys file to count duplicates.
import { createConnection } from "node:net";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { exec } from "node:child_process";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { promisify } from "node:util";

const { values: opts } = parseArgs({ options: {
    socket: { type: "string" },
    terminal: { type: "string" },
    path: { type: "string", default: "ssh" },
    log: { type: "string" },
    peer: { type: "string" },
    keys: { type: "string", default: "200" },
    "quiet-ms": { type: "string", default: "0" },
    "hook-at": { type: "string" },
    "hook-command": { type: "string" },
    "busy-terminal": { type: "string" },
    "trace-frames": { type: "boolean" },
} });
if (!opts.socket || !opts.terminal || Boolean(opts.log) !== Boolean(opts.peer)) {
    throw new Error("use --socket PATH --terminal machine/tN, with --log CORE_LOG and --peer ENDPOINT_ID for Home");
}

const started = performance.now();
const socket = createConnection(opts.socket);
socket.setNoDelay(true);
let input = Buffer.alloc(0);
let expectingHello = true;
let channel = 0;
let busyChannel = 0;
let screen = "";
let streamError;
let lastPath;

function record(row) {
    console.log(JSON.stringify(row));
}

function path() {
    if (!opts.log) return opts.path;
    const prefix = `core: home line ${opts.peer}: `;
    const text = readFileSync(opts.log, "utf8");
    return text.split("\n").reverse().find((line) => line.startsWith(prefix))?.slice(prefix.length) ?? "unknown";
}

function send(stream, kind, payload) {
    const frame = Buffer.alloc(9 + payload.length);
    frame.writeUInt32LE(stream);
    frame[4] = kind;
    frame.writeUInt32LE(payload.length, 5);
    payload.copy(frame, 9);
    if (!socket.destroyed) socket.write(frame);
}

function request(id, method, params) {
    return JSON.stringify({ jsonrpc: "2.0", id, method, params });
}

let resolveScreen;
const firstScreen = new Promise((resolve) => { resolveScreen = resolve; });
let pending;
const echoes = new Map();
const marker = /HHKEY(\d{4})END/g;

socket.on("data", (bytes) => {
    input = Buffer.concat([input, bytes]);
    if (expectingHello) {
        const newline = input.indexOf(10);
        if (newline < 0) return;
        const hello = JSON.parse(input.subarray(0, newline));
        if (!hello.result?.framed) throw new Error(JSON.stringify(hello));
        input = input.subarray(newline + 1);
        expectingHello = false;
        send(0, 0, Buffer.from(request(2, "terminal.attach", { terminal: opts.terminal, cols: 120, rows: 40 })));
    }
    while (input.length >= 9) {
        const stream = input.readUInt32LE();
        const kind = input[4];
        const n = input.readUInt32LE(5);
        if (input.length < n + 9) return;
        const payload = input.subarray(9, n + 9);
        input = input.subarray(n + 9);
        if (stream === 0 && kind === 0) {
            const reply = JSON.parse(payload);
            if (reply.id === 2) {
                if (reply.error) throw new Error(JSON.stringify(reply.error));
                channel = reply.result.channel;
                if (opts["busy-terminal"]) {
                    send(0, 0, Buffer.from(request(3, "terminal.attach", {
                        terminal: opts["busy-terminal"], cols: 120, rows: 40, observe: true,
                    })));
                }
            } else if (reply.id === 3) {
                if (reply.error) throw new Error(JSON.stringify(reply.error));
                busyChannel = reply.result.channel;
            }
        } else if ((stream === channel || stream === busyChannel) && kind === 0) {
            const credit = Buffer.alloc(4);
            credit.writeUInt32LE(n);
            send(stream, 1, credit);
            if (stream !== channel) continue;
            if (opts["trace-frames"]) record({ atMs: performance.now() - started, frame: payload.toString() });
            screen += payload.toString();
            if (screen.includes("HHREADY")) resolveScreen(performance.now());
            let consumed = 0;
            for (const match of screen.matchAll(marker)) {
                const index = Number(match[1]);
                consumed = match.index + match[0].length;
                echoes.set(index, (echoes.get(index) ?? 0) + 1);
                if (pending?.index === index) pending.resolve(performance.now());
            }
            screen = screen.slice(Math.max(consumed, screen.length - 64));
        } else if (stream === channel && kind === 2) {
            streamError = "viewer closed";
        }
    }
});
socket.on("error", (error) => { streamError = error.message; });

const measurements = [];
let recoveringSince;
let recoveryMs;
const execAsync = promisify(exec);
const count = Number(opts.keys);
try {
    await once(socket, "connect");
    socket.write(`${request(1, "hello", { framed: true })}\n`);
    const first = await Promise.race([firstScreen, sleep(10_000, undefined, { ref: false })]);
    if (first === undefined) throw new Error("first screen timed out");
    record({ firstScreenMs: first - started, path: path() });
    await sleep(Number(opts["quiet-ms"]));
    for (let index = 0; index < count; index++) {
        if (streamError) throw new Error(streamError);
        if (index === Number(opts["hook-at"]) && opts["hook-command"]) {
            record({ hookStartedAtMs: performance.now() - started });
            await execAsync(opts["hook-command"]);
            recoveringSince = performance.now();
            record({ networkAvailableAtMs: recoveringSince - started });
        }
        const key = `HHKEY${String(index).padStart(4, "0")}END`;
        const echo = new Promise((resolve) => { pending = { index, resolve }; });
        const sent = performance.now();
        send(channel, 0, Buffer.from(key));
        const received = await Promise.race([echo, sleep(recoveringSince === undefined ? 2000 : 250, undefined, { ref: false })]);
        const latency = received === undefined ? null : received - sent;
        lastPath = path();
        record({ key, sentAtMs: sent - started, latencyMs: latency, path: lastPath });
        pending = undefined;
        if (latency !== null) {
            measurements.push(latency);
            if (recoveringSince !== undefined) {
                recoveryMs = received - recoveringSince;
                recoveringSince = undefined;
            }
        }
        await sleep(100 + (index * 73) % 151);
    }
    measurements.sort((a, b) => a - b);
    const percentile = (p) => measurements[Math.ceil(measurements.length * p) - 1] ?? null;
    record({ samples: count, received: measurements.length, timeouts: count - measurements.length,
        p50Ms: percentile(0.5), p95Ms: percentile(0.95), recoveryMs, path: lastPath,
        duplicateEchoes: [...echoes.values()].reduce((total, n) => total + n - 1, 0) });
} finally {
    socket.destroy();
}
