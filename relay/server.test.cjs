'use strict';

const assert = require('node:assert/strict');
const {
    createHash, createHmac, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes,
} = require('node:crypto');
const {once} = require('node:events');
const {test} = require('node:test');
const WebSocket = require('ws');
const {createRelay} = require('./server.cjs');

function key() {
    const pair = generateKeyPairSync('ec', {namedCurve: 'prime256v1'});
    const der = pair.publicKey.export({format: 'der', type: 'spki'});
    return {
        id: createHash('sha256').update(der).digest('hex').slice(0, 24),
        publicKey: der.toString('base64'),
        privateKey: pair.privateKey,
    };
}

test('public client flow preserves opaque messages and cleans the active pair', {timeout: 10000}, async t => {
    const relay = createRelay().listen(0, '127.0.0.1');
    await once(relay, 'listening');
    const address = '127.0.0.1:' + relay.address().port;
    const clients = new Set();
    t.after(() => {
        for (const ws of clients) ws.terminate();
        relay.close();
    });

    async function connect(path = '/civis-unattended/ws') {
        const ws = new WebSocket('ws://' + address + path);
        clients.add(ws);
        const frames = [];
        const waiting = [];
        ws.on('message', (frame, binary) => {
            const value = binary ? frame : JSON.parse(frame);
            if (waiting.length) waiting.shift()(value);
            else frames.push(value);
        });
        await once(ws, 'open');
        return {
            ws,
            send(message) { ws.send(JSON.stringify(message)); },
            receive() {
                if (frames.length) return Promise.resolve(frames.shift());
                return new Promise(resolve => waiting.push(resolve));
            },
        };
    }

    const health = await fetch('http://' + address + '/civis-unattended/health');
    assert.deepEqual(await health.json(), {status: 'ok'});
    assert.equal((await fetch('http://' + address + '/private')).status, 404);
    const hostKey = key();
    const guestKey = key();
    const epoch = randomBytes(16).toString('base64');
    const announcement = {type: 'host', id: hostKey.id, publicKey: hostKey.publicKey, epoch};

    async function receiveChallenge(client) {
        client.send(announcement);
        const challenge = await client.receive();
        assert.equal(challenge.type, 'challenge');
        assert.equal(Buffer.from(challenge.nonce, 'base64').length, 32);
        return challenge;
    }

    function prove(challenge) {
        const publicKey = createPublicKey({
            key: Buffer.from(challenge.publicKey, 'base64'), format: 'der', type: 'spki',
        });
        const secret = diffieHellman({privateKey: hostKey.privateKey, publicKey});
        return createHmac('sha256', secret).update(Buffer.from(challenge.nonce, 'base64')).digest('base64');
    }

    const falseHost = await connect();
    falseHost.send({...announcement, id: guestKey.id});
    assert.deepEqual(await falseHost.receive(), {type: 'error', message: 'Invalid device key or epoch'});

    const unproved = await connect();
    const unprovedChallenge = await receiveChallenge(unproved);
    const lookupBeforeProof = await connect();
    lookupBeforeProof.send({type: 'lookup', id: hostKey.id});
    assert.deepEqual(await lookupBeforeProof.receive(), {type: 'error', message: 'Device unavailable'});

    const host = await connect('/ws');
    const challenge = await receiveChallenge(host);
    assert.notEqual(challenge.nonce, unprovedChallenge.nonce);
    assert.notEqual(challenge.publicKey, unprovedChallenge.publicKey);
    const correctProof = prove(challenge);
    host.send({type: 'hostProof', proof: correctProof});
    assert.deepEqual(await host.receive(), {type: 'hosting'});
    unproved.send({type: 'hostProof', proof: correctProof});
    assert.deepEqual(await unproved.receive(), {type: 'error', message: 'Invalid host proof'});
    const duplicate = await connect();
    duplicate.send({type: 'hostProof', proof: prove(await receiveChallenge(duplicate))});
    assert.deepEqual(await duplicate.receive(), {type: 'error', message: 'Device ID is already connected'});

    const unavailable = await connect();
    unavailable.send({type: 'lookup', id: guestKey.id});
    assert.deepEqual(await unavailable.receive(), {type: 'error', message: 'Device unavailable'});
    const proof = randomBytes(32).toString('base64');
    async function requestSession() {
        const guest = await connect();
        guest.send({type: 'lookup', id: hostKey.id});
        assert.deepEqual(await guest.receive(), {type: 'hostKey', publicKey: hostKey.publicKey, epoch});
        guest.send({type: 'join', publicKey: guestKey.publicKey, proof});
        assert.deepEqual(await guest.receive(), {type: 'waiting'});
        assert.deepEqual(await host.receive(), {type: 'request', publicKey: guestKey.publicKey, proof});
        return guest;
    }
    const rejected = await requestSession();
    host.send({type: 'reject'});
    assert.deepEqual(await rejected.receive(), {type: 'error', message: 'Connection refused'});
    const cancelled = await requestSession();
    cancelled.ws.close();
    assert.deepEqual(await host.receive(), {type: 'cancelled'});

    const guest = await requestSession();
    const confirmation = randomBytes(32).toString('base64');
    host.send({type: 'accept', proof: confirmation});
    assert.deepEqual(await guest.receive(), {type: 'ready', proof: confirmation});
    assert.deepEqual(await host.receive(), {type: 'ready', proof: confirmation});
    const hostFrame = randomBytes(100);
    host.ws.send(hostFrame);
    assert.deepEqual(await guest.receive(), hostFrame);
    const guestFrame = randomBytes(100);
    guest.ws.send(guestFrame);
    assert.deepEqual(await host.receive(), guestFrame);

    const closed = once(host.ws, 'close');
    guest.ws.close();
    await closed;
    const reconnected = await connect();
    reconnected.send({type: 'hostProof', proof: prove(await receiveChallenge(reconnected))});
    assert.deepEqual(await reconnected.receive(), {type: 'hosting'});
});
