'use strict';

const http = require('node:http');
const net = require('node:net');
const {
    createHash, createHmac, createPublicKey, diffieHellman,
    generateKeyPairSync, randomBytes, timingSafeEqual,
} = require('node:crypto');
const {WebSocket, WebSocketServer} = require('ws');

const ID = /^[0-9a-f]{24}$/;
const MAX_CONNECTIONS = 512;
const MAX_FRAME = 2 * 1024 * 1024;
const MAX_BUFFERED = 8 * 1024 * 1024;
const MAX_TRANSIT = 64 * 1024 * 1024;
const MAX_CONTROL = 4096;
const WINDOW_MS = 60 * 1000;
const MAX_BUCKETS = 8192;
const FIRST_FRAME_MS = 8000;
const JOIN_MS = 10000;
const CONSENT_MS = 45000;
const WS_PATHS = new Set(['/ws', '/civis-unattended/ws']);
const HEALTH_PATHS = new Set(['/health', '/civis-unattended/health']);

function decodeBase64(value, minimum, maximum) {
    if (typeof value !== 'string' || value.length > Math.ceil(maximum / 3) * 4 ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
    const bytes = Buffer.from(value, 'base64');
    return bytes.length >= minimum && bytes.length <= maximum &&
        bytes.toString('base64') === value ? bytes : null;
}

function deviceKey(value) {
    const bytes = decodeBase64(value, 80, 128);
    if (!bytes) return null;
    try {
        const key = createPublicKey({key: bytes, format: 'der', type: 'spki'});
        if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' ||
            !key.export({format: 'der', type: 'spki'}).equals(bytes)) return null;
        const id = createHash('sha256').update(bytes).digest('hex').slice(0, 24);
        return {key, id};
    } catch {
        return null;
    }
}

function clientAddress(request, trustLoopbackProxy) {
    const peer = request.socket.remoteAddress || '';
    const loopback = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
    const forwarded = request.headers['x-forwarded-for'];
    if (trustLoopbackProxy && loopback && typeof forwarded === 'string') {
        // Enable only when the local proxy appends the connection address itself.
        const last = forwarded.split(',').pop().trim();
        if (net.isIP(last)) return last;
    }
    return peer;
}

function createRelay({trustLoopbackProxy = false} = {}) {
    const hosts = new Map();
    const attempts = new Map();
    const peers = new Set();
    let transitBytes = 0;
    const sockets = new WebSocketServer({
        noServer: true, clientTracking: false, perMessageDeflate: false, maxPayload: MAX_FRAME,
    });

    const server = http.createServer({headersTimeout: 8000, requestTimeout: 10000}, (request, response) => {
        if (request.method === 'GET' && HEALTH_PATHS.has(request.url)) {
            response.writeHead(200, {
                'Content-Type': 'application/json',
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
            });
            response.end('{"status":"ok"}\n');
        } else {
            response.writeHead(404);
            response.end();
        }
    });

    function cleanAttempts(now = Date.now()) {
        for (const [key, bucket] of attempts) {
            if (bucket.until <= now) attempts.delete(key);
        }
    }

    function permit(kind, value, limit) {
        const now = Date.now();
        const key = kind + ':' + value;
        let current = attempts.get(key);
        if (!current || current.until <= now) {
            if (!current && attempts.size >= MAX_BUCKETS) return false;
            current = {used: 0, until: now + WINDOW_MS};
            attempts.set(key, current);
        }
        if (current.used >= limit) return false;
        current.used += 1;
        return true;
    }

    function send(peer, message) {
        if (peer.ws.readyState !== WebSocket.OPEN || peer.closing) return false;
        peer.ws.send(JSON.stringify(message));
        return true;
    }

    function close(peer, code = 1000) {
        if (peer.closing) return;
        peer.closing = true;
        clearTimeout(peer.deadline);
        peer.ws.close(code);
        const force = setTimeout(() => peer.ws.terminate(), 2000);
        force.unref();
        peer.ws.once('close', () => clearTimeout(force));
    }

    function deny(peer, message) {
        send(peer, {type: 'error', message});
        close(peer, 1008);
    }

    function setDeadline(peer, milliseconds) {
        clearTimeout(peer.deadline);
        peer.deadline = setTimeout(() => deny(peer, 'Request timed out'), milliseconds);
        peer.deadline.unref();
    }

    function cleanPeer(peer) {
        clearTimeout(peer.deadline);
        peer.expectedHostProof?.fill(0);
        peers.delete(peer);
        if (hosts.get(peer.id) === peer) hosts.delete(peer.id);
        const partner = peer.partner;
        peer.partner = null;
        if (!partner || partner.partner !== peer) return;
        partner.partner = null;
        if (peer.phase === 'active' || partner.phase === 'waiting') {
            close(partner);
        } else if (partner.phase === 'host') {
            send(partner, {type: 'cancelled'});
        }
    }

    function availableHost(id) {
        const host = hosts.get(id);
        return host?.phase === 'host' && !host.partner && !host.closing &&
            host.ws.readyState === WebSocket.OPEN ? host : null;
    }

    function challengeHost(peer, message) {
        if (!permit('registration-ip', peer.address, 120)) return deny(peer, 'Too many requests');
        const device = deviceKey(message.publicKey);
        if (device?.id !== peer.id || !decodeBase64(message.epoch, 16, 16)) {
            return deny(peer, 'Invalid device key or epoch');
        }
        const ephemeral = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
        const nonce = randomBytes(32);
        const secret = diffieHellman({privateKey: ephemeral.privateKey, publicKey: device.key});
        try {
            peer.expectedHostProof = createHmac('sha256', secret).update(nonce).digest();
        } finally {
            secret.fill(0);
        }
        peer.publicKey = message.publicKey;
        peer.epoch = message.epoch;
        peer.phase = 'host-proof';
        setDeadline(peer, FIRST_FRAME_MS);
        send(peer, {
            type: 'challenge',
            publicKey: ephemeral.publicKey.export({format: 'der', type: 'spki'}).toString('base64'),
            nonce: nonce.toString('base64'),
        });
    }

    function registerHost(peer, message) {
        const expected = peer.expectedHostProof;
        const proof = message.type === 'hostProof' && decodeBase64(message.proof, 32, 32);
        const valid = proof && timingSafeEqual(expected, proof);
        expected.fill(0);
        if (proof) proof.fill(0);
        delete peer.expectedHostProof;
        if (!valid) return deny(peer, 'Invalid host proof');
        if (hosts.has(peer.id)) return deny(peer, 'Device ID is already connected');
        peer.phase = 'host';
        hosts.set(peer.id, peer);
        clearTimeout(peer.deadline);
        send(peer, {type: 'hosting'});
    }

    function handleFirst(peer, message) {
        if (typeof message.id !== 'string' || !ID.test(message.id)) {
            return deny(peer, 'Invalid device ID');
        }
        peer.id = message.id;
        if (message.type === 'host') {
            challengeHost(peer, message);
        } else if (message.type === 'lookup') {
            if (!permit('lookup-ip', peer.address, 120) || !permit('lookup-id', peer.id, 12)) {
                return deny(peer, 'Too many requests');
            }
            const host = availableHost(peer.id);
            if (!host) return deny(peer, 'Device unavailable');
            peer.phase = 'lookup';
            peer.selectedHost = host;
            setDeadline(peer, JOIN_MS);
            send(peer, {type: 'hostKey', publicKey: host.publicKey, epoch: host.epoch});
        } else {
            deny(peer, 'Invalid first message');
        }
    }

    function handleJoin(peer, message) {
        if (!permit('join-ip', peer.address, 60) || !permit('join-id', peer.id, 8)) {
            return deny(peer, 'Too many requests');
        }
        if (message.type !== 'join' || !deviceKey(message.publicKey) ||
            !decodeBase64(message.proof, 16, 1024)) return deny(peer, 'Invalid join');
        const host = availableHost(peer.id);
        if (!host || host !== peer.selectedHost) return deny(peer, 'Device unavailable');
        peer.phase = 'waiting';
        peer.partner = host;
        host.partner = peer;
        setDeadline(peer, CONSENT_MS);
        send(host, {type: 'request', publicKey: message.publicKey, proof: message.proof});
        send(peer, {type: 'waiting'});
    }

    function hostResponse(host, message) {
        const guest = host.partner;
        if (!guest || guest.closing || guest.ws.readyState !== WebSocket.OPEN) return;
        if (message.type === 'reject') {
            host.partner = null;
            guest.partner = null;
            return deny(guest, 'Connection refused');
        }
        if (message.type !== 'accept' || !decodeBase64(message.proof, 16, 1024)) {
            return deny(host, 'Invalid host response');
        }
        clearTimeout(guest.deadline);
        guest.phase = host.phase = 'active';
        send(host, {type: 'ready', proof: message.proof});
        send(guest, {type: 'ready', proof: message.proof});
    }

    function relayBinary(peer, frame, binary) {
        if (!binary) return deny(peer, 'Binary frames required');
        const partner = peer.partner;
        if (!partner || partner.closing || partner.ws.readyState !== WebSocket.OPEN ||
            partner.ws.bufferedAmount + frame.length > MAX_BUFFERED ||
            transitBytes + frame.length > MAX_TRANSIT) {
            return close(peer, 1013);
        }
        transitBytes += frame.length;
        partner.ws.send(frame, {binary: true}, error => {
            transitBytes -= frame.length;
            if (error) close(partner, 1011);
        });
    }

    function onFrame(peer, frame, binary) {
        if (peer.closing) return;
        if (peer.phase === 'active') return relayBinary(peer, frame, binary);
        if (binary || frame.length > MAX_CONTROL) return deny(peer, 'Invalid control message');
        let message;
        try {
            message = JSON.parse(frame.toString('utf8'));
        } catch {
            return deny(peer, 'Invalid control message');
        }
        if (!message || typeof message !== 'object' || Array.isArray(message)) {
            return deny(peer, 'Invalid control message');
        }
        if (peer.phase === 'first') return handleFirst(peer, message);
        if (peer.phase === 'host-proof') return registerHost(peer, message);
        if (peer.phase === 'lookup') return handleJoin(peer, message);
        if (peer.phase === 'host') return hostResponse(peer, message);
        return deny(peer, 'Unexpected control message');
    }

    server.on('upgrade', (request, socket, head) => {
        if (request.method !== 'GET' || !WS_PATHS.has(request.url) || peers.size >= MAX_CONNECTIONS) {
            socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
            return;
        }
        sockets.handleUpgrade(request, socket, head, ws => {
            const peer = {ws, phase: 'first', address: clientAddress(request, trustLoopbackProxy), alive: true};
            peers.add(peer);
            setDeadline(peer, FIRST_FRAME_MS);
            ws.on('pong', () => { peer.alive = true; });
            ws.on('message', (frame, binary) => onFrame(peer, frame, binary));
            ws.on('close', () => cleanPeer(peer));
            ws.on('error', () => ws.terminate());
        });
    });

    const heartbeat = setInterval(() => {
        for (const peer of peers) {
            if (peer.ws.readyState !== WebSocket.OPEN) continue;
            if (!peer.alive) {
                peer.ws.terminate();
            } else {
                peer.alive = false;
                peer.ws.ping();
            }
        }
        cleanAttempts();
    }, 30000);
    heartbeat.unref();
    server.on('close', () => {
        clearInterval(heartbeat);
        for (const peer of peers) peer.ws.terminate();
    });
    return server;
}

if (require.main === module) {
    const port = Number(process.env.PORT ?? '18986');
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid relay port');
    createRelay({trustLoopbackProxy: process.env.CIVIS_TRUST_LOOPBACK_PROXY === '1'})
        .listen(port, process.env.HOST || '127.0.0.1');
}

module.exports = {createRelay};
