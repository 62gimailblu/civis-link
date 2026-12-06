'use strict';

const { randomUUID } = require('node:crypto');
const WebSocket = require('ws');

function inviteForSession({ portal, cookie, groupForAccount, connect = (url, options) => new WebSocket(url, options) }) {
    const origin = new URL(portal);
    if (origin.protocol !== 'https:' || origin.username || origin.password ||
        origin.search || origin.hash || !cookie || /[\r\n]/.test(cookie)) {
        return Promise.reject(new Error('Invalid portal or session'));
    }

    const endpoint = new URL(origin.pathname.replace(/\/$/, '') + '/control.ashx', origin);
    endpoint.protocol = 'wss:';
    const responseid = randomUUID();

    return new Promise((resolve, reject) => {
        const ws = connect(endpoint, {
            headers: { Cookie: cookie },
            origin: origin.origin,
            followRedirects: false,
            handshakeTimeout: 8000,
            maxPayload: 1048576,
        });
        const timer = setTimeout(() => finish(new Error('MeshCentral response timed out')), 10000);
        let account;
        let group;
        let done = false;

        function finish(error, result) {
            if (done) return;
            done = true;
            clearTimeout(timer);
            ws.terminate();
            if (error) reject(error);
            else resolve(result);
        }

        ws.on('error', () => finish(new Error('MeshCentral connection failed')));
        ws.on('close', () => finish(new Error('MeshCentral closed the session')));
        ws.on('message', raw => {
            let message;
            try {
                message = JSON.parse(raw.toString());
                if (!message || typeof message !== 'object') throw new Error();
            } catch {
                return finish(new Error('Invalid MeshCentral response'));
            }
            if (message.action === 'close') {
                return finish(new Error('MeshCentral session rejected'));
            }
            if (message.action === 'userinfo' && !account) {
                account = message.userinfo?._id;
                if (typeof account !== 'string' || !account.startsWith('user/')) {
                    return finish(new Error('MeshCentral account could not be verified'));
                }
                try {
                    group = groupForAccount(account);
                } catch {
                    return finish(new Error('Could not resolve the account group'));
                }
                if (typeof group !== 'string' || !group.startsWith('mesh/')) {
                    return finish(new Error('No authorized device group configured'));
                }
                ws.send(JSON.stringify({ action: 'createInviteLink', meshid: group, expire: 1, flags: 1, responseid }));
            }
            if (message.action === 'createInviteLink' && message.responseid === responseid) {
                if (!account || message.meshid !== group || typeof message.url !== 'string') {
                    return finish(new Error('MeshCentral refused the group invitation'));
                }
                try {
                    const url = new URL(message.url);
                    if (url.origin !== origin.origin || url.pathname !== origin.pathname.replace(/\/$/, '') + '/agentinvite' ||
                        url.username || url.password || url.hash || [...url.searchParams.keys()].join() !== 'c' ||
                        !url.searchParams.get('c')) throw new Error();
                    return finish(null, { account, invite: url.href });
                } catch {
                    return finish(new Error('MeshCentral returned an invalid invitation'));
                }
            }
        });
    });
}

module.exports = { inviteForSession };
