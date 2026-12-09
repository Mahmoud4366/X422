// X422 Raw P2P Server SDK v2.0 — 1-Request Encrypted Signaling + Millisecond WebRTC P2P
// Zero dependencies. Works in browser <script src=".../x422.js"></script> and Node v22+.
(() => {
  'use strict';

  const KEY_REGEX = /^X422-KEY-[a-f0-9]{32}$/i;
  const DEFAULT_ICE = [
    { urls: 'stun:stun.cloudflare.com:3478' },
    { urls: 'stun:stun.l.google.com:19302' },
  ];
  const DEFAULT_BASE = 'https://mahmoud4366.github.io/X422';
  const SCRIPT_BASE = (typeof document !== 'undefined' && document.currentScript && document.currentScript.src)
    ? document.currentScript.src.replace(/\/[^/?#]+([?#].*)?$/, '')
    : (typeof location !== 'undefined' && location.protocol && location.protocol.startsWith('http')
        ? (location.origin + location.pathname.replace(/\/[^/]*$/, ''))
        : DEFAULT_BASE);

  const authCache = new Map();
  const configCache = new Map();

  function toB64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromB64Url(str) {
    const pad = (4 - (str.length % 4)) % 4;
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function utf8ToB64(text) {
    const bytes = new TextEncoder().encode(text);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  function b64ToUtf8(b64) {
    const bin = atob(String(b64).replace(/\s+/g, ''));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  async function sha256Hex(text) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
  }

  async function runStream(bytes, stream) {
    const writeDone = (async () => {
      const w = stream.writable.getWriter();
      await w.write(bytes);
      await w.close();
    })();
    const r = stream.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await r.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    await writeDone;
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return merged;
  }

  async function deflateBytes(bytes) {
    if (typeof CompressionStream !== 'undefined') {
      try {
        return { compressed: true, bytes: await runStream(bytes, new CompressionStream('deflate-raw')) };
      } catch {}
    }
    return { compressed: false, bytes };
  }

  async function inflateBytes(bytes) {
    if (typeof DecompressionStream === 'undefined') throw new Error('DecompressionStream unavailable');
    return runStream(bytes, new DecompressionStream('deflate-raw'));
  }

  async function deriveSignalKey(key, room) {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey(
      'raw',
      enc.encode(`${key}:${room}`),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: enc.encode(`x422-r1:${room}`),
        iterations: 100000,
        hash: 'SHA-256',
      },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptSignal(obj, key, room) {
    const raw = new TextEncoder().encode(JSON.stringify(obj));
    const { compressed, bytes } = await deflateBytes(raw);
    const aesKey = await deriveSignalKey(key, room);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const flagged = new Uint8Array(1 + bytes.length);
    flagged[0] = compressed ? 1 : 0;
    flagged.set(bytes, 1);
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, flagged);
    const cipher = new Uint8Array(cipherBuf);
    const packed = new Uint8Array(12 + cipher.length);
    packed.set(iv, 0);
    packed.set(cipher, 12);
    return 'e:' + toB64Url(packed);
  }

  async function decryptSignal(token, key, room) {
    const s = String(token || '').trim();
    if (!s.startsWith('e:')) throw new Error('X422_INVALID_SIGNAL');
    const packed = fromB64Url(s.slice(2));
    if (packed.length < 13) throw new Error('X422_INVALID_SIGNAL');
    const iv = packed.subarray(0, 12);
    const cipher = packed.subarray(12);
    const aesKey = await deriveSignalKey(key, room);
    let plainBuf;
    try {
      plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, cipher);
    } catch {
      throw new Error('X422_DECRYPT_FAILED');
    }
    const flagged = new Uint8Array(plainBuf);
    const isCompressed = flagged[0] === 1;
    const inner = flagged.subarray(1);
    const jsonBytes = isCompressed ? await inflateBytes(inner) : inner;
    return JSON.parse(new TextDecoder().decode(jsonBytes));
  }

  function waitForIce(pc, maxWaitMs = 1200) {
    if (pc.iceGatheringState === 'complete') {
      return Promise.resolve({ reason: 'complete', ms: 0 });
    }
    const t0 = performance.now();
    return new Promise((resolve) => {
      let done = false;
      let fastTimer = null;
      const finish = (reason) => {
        if (done) return;
        done = true;
        clearTimeout(hardTimer);
        if (fastTimer) clearTimeout(fastTimer);
        pc.removeEventListener('icegatheringstatechange', onState);
        pc.removeEventListener('icecandidate', onCand);
        resolve({ reason, ms: Math.round((performance.now() - t0) * 10) / 10 });
      };
      const onState = () => { if (pc.iceGatheringState === 'complete') finish('complete'); };
      const onCand = (ev) => {
        if (!ev.candidate) { finish('null-candidate'); return; }
        const c = ev.candidate.candidate || '';
        const t = ev.candidate.type || '';
        if ((t === 'srflx' || t === 'relay' || c.includes(' typ srflx ') || c.includes(' typ relay ')) && !fastTimer) {
          const rem = Math.max(0, maxWaitMs - (performance.now() - t0));
          fastTimer = setTimeout(() => finish('srflx-fast'), Math.min(350, rem));
        }
      };
      const hardTimer = setTimeout(() => finish('max-wait-cap'), maxWaitMs);
      pc.addEventListener('icegatheringstatechange', onState);
      pc.addEventListener('icecandidate', onCand);
    });
  }

  class X422Client {
    constructor({
      key = '',
      room = 'X422-ROOM',
      ghToken = '',
      baseUrl = '',
      repo = '',
      signalIssue = 0,
      turn = null,
    } = {}) {
      this.key = String(key || '').trim();
      this.room = String(room || 'X422-ROOM').trim();
      this.ghToken = String(ghToken || '').trim();
      this.baseUrl = String(baseUrl || SCRIPT_BASE).replace(/\/+$/, '');
      this._repoOverride = String(repo || '').trim();
      this._issueOverride = Number(signalIssue || 0);
      this.repo = this._repoOverride || 'Mahmoud4366/X422';
      this.signalIssue = this._issueOverride;
      this.turn = turn;
      this.iceServers = [...DEFAULT_ICE];
      this.pc = null;
      this.reliableCh = null;
      this.fastCh = null;
      this.rttMs = null;
      this.jitterMs = 0;
      this.icePath = 'pending';
      this._lastRtt = null;
      this._pingTimer = null;
      this._statsTimer = null;
      this._abort = null;
      this._pending = new Map();
      this._listeners = new Map();
      this._readyResolve = null;
      this._readyReject = null;
      this._verified = false;
    }

    on(event, fn) {
      if (!this._listeners.has(event)) this._listeners.set(event, new Set());
      this._listeners.get(event).add(fn);
      return () => this.off(event, fn);
    }

    off(event, fn) {
      this._listeners.get(event)?.delete(fn);
    }

    _emit(event, payload, meta) {
      this._listeners.get(event)?.forEach((fn) => {
        try { fn(payload, meta); } catch {}
      });
    }

    _log(msg) {
      this._emit('log', msg);
    }

    async verifyKey() {
      const t0 = performance.now();
      if (!KEY_REGEX.test(this.key)) {
        throw new Error('X422_UNAUTHORIZED');
      }
      let auth = authCache.get(this.baseUrl);
      if (!auth) {
        const res = await fetch(`${this.baseUrl}/api/auth.json`, { cache: 'default' });
        if (!res.ok) throw new Error(`X422_AUTH_FETCH_${res.status}`);
        auth = await res.json();
        authCache.set(this.baseUrl, auth);
      }
      const got = await sha256Hex(`${auth.salt}:${this.key}`);
      if (got !== auth.key_sha256) {
        throw new Error('X422_UNAUTHORIZED');
      }
      this._verified = true;
      return {
        valid: true,
        format: auth.format,
        ms: Math.round((performance.now() - t0) * 100) / 100,
      };
    }

    async loadConfig() {
      let cfg = configCache.get(this.baseUrl);
      if (!cfg) {
        const res = await fetch(`${this.baseUrl}/api/config.json`, { cache: 'default' });
        if (!res.ok) throw new Error(`X422_CONFIG_FETCH_${res.status}`);
        cfg = await res.json();
        configCache.set(this.baseUrl, cfg);
      }
      if (!this._repoOverride && cfg.repo) this.repo = cfg.repo;
      if (!this._issueOverride && cfg.signal_issue) this.signalIssue = Number(cfg.signal_issue);
      const baseIce = Array.isArray(cfg.ice_servers) && cfg.ice_servers.length ? cfg.ice_servers : DEFAULT_ICE;
      this.iceServers = [...baseIce];
      if (this.turn && this.turn.urls) this.iceServers.push(this.turn);
      return cfg;
    }

    _ghHeaders(extra = {}) {
      const h = { Accept: 'application/vnd.github+json', ...extra };
      if (this.ghToken) h.Authorization = `Bearer ${this.ghToken}`;
      return h;
    }

    async _resolveIssue() {
      if (this.signalIssue > 0) return this.signalIssue;
      const listRes = await fetch(`https://api.github.com/repos/${this.repo}/issues?state=open&per_page=20`, {
        headers: this._ghHeaders(),
        cache: 'no-store',
      });
      if (!listRes.ok) throw new Error(`X422_ISSUE_LIST_${listRes.status}`);
      const list = await listRes.json();
      const found = list.find((i) => !i.pull_request && i.title === 'X422-SIGNAL');
      if (found) {
        this.signalIssue = found.number;
        return this.signalIssue;
      }
      if (!this.ghToken) throw new Error('X422_SIGNAL_ISSUE_MISSING');
      const crRes = await fetch(`https://api.github.com/repos/${this.repo}/issues`, {
        method: 'POST',
        headers: this._ghHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ title: 'X422-SIGNAL', body: 'X422 Raw P2P Server Channel.' }),
      });
      if (!crRes.ok) throw new Error(`X422_ISSUE_CREATE_${crRes.status}`);
      const created = await crRes.json();
      this.signalIssue = created.number;
      return this.signalIssue;
    }

    async _postComment(issueNum, type, encoded) {
      const t0 = performance.now();
      const res = await fetch(`https://api.github.com/repos/${this.repo}/issues/${issueNum}/comments`, {
        method: 'POST',
        headers: this._ghHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ body: `X422R1:${this.room}:${type}:${encoded}` }),
      });
      const ms = Math.round((performance.now() - t0) * 10) / 10;
      if (!res.ok) throw new Error(`X422_SIGNAL_POST_${res.status}`);
      const data = await res.json();
      return { ms, commentId: data.id };
    }

    async _pollComment({ issueNum, expectedType, sinceIso, minCommentId = 0, timeoutMs = 90000 }) {
      const prefix = `X422R1:${this.room}:${expectedType}:`;
      const tStart = performance.now();
      const deadline = Date.now() + timeoutMs;
      let etag = null;
      let polls = 0;

      while (Date.now() < deadline) {
        if (this._abort?.signal.aborted) throw new Error('X422_ABORTED');
        polls += 1;
        const hdrs = etag ? { 'If-None-Match': etag } : {};
        const url = `https://api.github.com/repos/${this.repo}/issues/${issueNum}/comments?since=${encodeURIComponent(sinceIso)}&per_page=50`;
        const res = await fetch(url, {
          headers: this._ghHeaders(hdrs),
          cache: 'no-store',
          signal: this._abort?.signal,
        });
        const nextEtag = res.headers.get('ETag');
        if (nextEtag) etag = nextEtag;

        if (res.status === 200) {
          const comments = await res.json();
          const nowMs = Date.now();
          for (let i = comments.length - 1; i >= 0; i--) {
            const c = comments[i];
            if (minCommentId && c.id <= minCommentId) continue;
            const body = (c.body || '').trim();
            if (!body.startsWith(prefix)) continue;
            if (nowMs - new Date(c.created_at).getTime() > 10 * 60 * 1000) continue;
            return {
              encoded: body.slice(prefix.length).trim(),
              polls,
              pollMs: Math.round((performance.now() - tStart) * 10) / 10,
            };
          }
        } else if (res.status !== 304) {
          throw new Error(`X422_SIGNAL_POLL_${res.status}`);
        }

        const wait = (performance.now() - tStart) < 10000 ? 350 : 900;
        await new Promise((r) => setTimeout(r, wait));
      }
      throw new Error('X422_SIGNAL_TIMEOUT');
    }

    _initPeer(role) {
      this._cleanupPeerOnly();
      this._abort = new AbortController();
      this.pc = new RTCPeerConnection({ iceServers: this.iceServers, iceCandidatePoolSize: 4 });
      this._emit('state', 'signaling');

      this.pc.onconnectionstatechange = () => {
        const st = this.pc?.connectionState;
        if (!st) return;
        this._emit('state', st);
        if (st === 'failed' || st === 'closed') {
          this._stopTelemetry();
          this._readyReject?.(new Error(`X422_PEER_${st.toUpperCase()}`));
          this._readyResolve = null;
          this._readyReject = null;
        }
      };

      this.pc.ondatachannel = (ev) => {
        if (ev.channel.label === 'reliable') this._bindReliable(ev.channel);
        else if (ev.channel.label === 'fast') this._bindFast(ev.channel);
      };

      if (role === 'host') {
        this._bindReliable(this.pc.createDataChannel('reliable', { ordered: true }));
        this._bindFast(this.pc.createDataChannel('fast', { ordered: false, maxRetransmits: 0 }));
      }
    }

    _bindReliable(ch) {
      this.reliableCh = ch;
      ch.onopen = () => {
        this._log('reliable channel OPEN');
        this._emit('open', { room: this.room });
        this._startTelemetry();
        this._readyResolve?.({ room: this.room });
        this._readyResolve = null;
        this._readyReject = null;
      };
      ch.onclose = () => {
        this._emit('close', { room: this.room });
      };
      ch.onmessage = (ev) => {
        let pkt;
        try { pkt = JSON.parse(ev.data); } catch { return; }
        if (pkt.k === 'm') {
          try { ch.send(JSON.stringify({ k: 'a', id: pkt.id, t: pkt.t })); } catch {}
          this._emit('message', pkt.p, { id: pkt.id });
        } else if (pkt.k === 'a') {
          const entry = this._pending.get(pkt.id);
          const rttMs = Math.max(0.1, Math.round((performance.now() - (entry ? entry.t : pkt.t)) * 10) / 10);
          if (entry) {
            this._pending.delete(pkt.id);
            entry.resolve({ id: pkt.id, rttMs });
          }
          this._emit('ack', { id: pkt.id, rttMs });
        }
      };
    }

    _bindFast(ch) {
      this.fastCh = ch;
      ch.onopen = () => {
        this._log('fast channel OPEN');
        this._startTelemetry();
      };
      ch.onmessage = (ev) => {
        let pkt;
        try { pkt = JSON.parse(ev.data); } catch { return; }
        if (pkt.k === 'p') {
          try { ch.send(JSON.stringify({ k: 'q', t: pkt.t })); } catch {}
        } else if (pkt.k === 'q') {
          const rttMs = Math.max(0.1, Math.round((performance.now() - pkt.t) * 10) / 10);
          if (this._lastRtt !== null) {
            this.jitterMs = Math.round((this.jitterMs * 0.7 + Math.abs(rttMs - this._lastRtt) * 0.3) * 10) / 10;
          }
          this._lastRtt = rttMs;
          this.rttMs = rttMs;
          this._emit('ping', { rttMs, jitterMs: this.jitterMs, icePath: this.icePath });
        } else if (pkt.k === 'f') {
          this._emit('fast', pkt.p);
        }
      };
    }

    _startTelemetry() {
      if (this._pingTimer) return;
      const pingNow = () => {
        if (this.fastCh?.readyState === 'open') {
          try { this.fastCh.send(JSON.stringify({ k: 'p', t: performance.now() })); } catch {}
        }
      };
      pingNow();
      this._pingTimer = setInterval(pingNow, 1000);
      this._statsTimer = setInterval(async () => {
        if (!this.pc) return;
        try {
          const stats = await this.pc.getStats();
          const locals = new Map();
          const remotes = new Map();
          let active = null;
          stats.forEach((r) => {
            if (r.type === 'local-candidate') locals.set(r.id, r);
            if (r.type === 'remote-candidate') remotes.set(r.id, r);
            if (r.type === 'transport' && r.selectedCandidatePairId) active = stats.get(r.selectedCandidatePairId);
          });
          if (!active) {
            stats.forEach((r) => {
              if (r.type === 'candidate-pair' && (r.nominated || r.state === 'succeeded')) active = r;
            });
          }
          if (active) {
            const lt = locals.get(active.localCandidateId)?.candidateType || '?';
            const rt = remotes.get(active.remoteCandidateId)?.candidateType || '?';
            this.icePath = lt === rt ? lt : `${lt}↔${rt}`;
            this._emit('ping', { rttMs: this.rttMs, jitterMs: this.jitterMs, icePath: this.icePath });
          }
        } catch {}
      }, 1000);
    }

    _stopTelemetry() {
      if (this._pingTimer) { clearInterval(this._pingTimer); this._pingTimer = null; }
      if (this._statsTimer) { clearInterval(this._statsTimer); this._statsTimer = null; }
    }

    _cleanupPeerOnly() {
      if (this._abort) { this._abort.abort(); this._abort = null; }
      this._stopTelemetry();
      try { this.reliableCh?.close(); } catch {}
      try { this.fastCh?.close(); } catch {}
      try { this.pc?.close(); } catch {}
      this.pc = null;
      this.reliableCh = null;
      this.fastCh = null;
      this._pending.forEach((p) => p.reject(new Error('X422_CLOSED')));
      this._pending.clear();
    }

    _waitChannelReady() {
      if (this.reliableCh?.readyState === 'open') return Promise.resolve({ room: this.room });
      return new Promise((resolve, reject) => {
        this._readyResolve = resolve;
        this._readyReject = reject;
      });
    }

    async host() {
      const t0 = performance.now();
      await this.verifyKey();
      await this.loadConfig();
      if (!this.ghToken) throw new Error('X422_GH_TOKEN_REQUIRED');
      const issueNum = await this._resolveIssue();

      this._initPeer('host');
      const readyP = this._waitChannelReady();
      const offer = await this.pc.createOffer();
      await this.pc.setLocalDescription(offer);
      const ice = await waitForIce(this.pc, 1200);
      const encOffer = await encryptSignal(
        { v: 1, r: this.room, t: 'offer', sdp: this.pc.localDescription.sdp, ts: Date.now() },
        this.key,
        this.room
      );

      const sinceIso = new Date(Date.now() - 120 * 1000).toISOString();
      const post = await this._postComment(issueNum, 'offer', encOffer);
      this._log(`Offer posted in ${post.ms} ms (Issue #${issueNum})`);

      const ansRes = await this._pollComment({
        issueNum,
        expectedType: 'answer',
        sinceIso,
        minCommentId: post.commentId,
      });
      const ans = await decryptSignal(ansRes.encoded, this.key, this.room);
      await this.pc.setRemoteDescription({ type: 'answer', sdp: ans.sdp });
      await readyP;
      return {
        room: this.room,
        issueNumber: issueNum,
        iceMs: ice.ms,
        postMs: post.ms,
        pollMs: ansRes.pollMs,
        totalMs: Math.round((performance.now() - t0) * 10) / 10,
      };
    }

    async join() {
      const t0 = performance.now();
      await this.verifyKey();
      await this.loadConfig();
      const issueNum = await this._resolveIssue();

      this._initPeer('join');
      const readyP = this._waitChannelReady();
      const sinceIso = new Date(Date.now() - 10 * 60 * 1000).toISOString();
      const offerRes = await this._pollComment({ issueNum, expectedType: 'offer', sinceIso });
      const offer = await decryptSignal(offerRes.encoded, this.key, this.room);
      await this.pc.setRemoteDescription({ type: 'offer', sdp: offer.sdp });

      const answer = await this.pc.createAnswer();
      await this.pc.setLocalDescription(answer);
      const ice = await waitForIce(this.pc, 1200);
      const encAns = await encryptSignal(
        { v: 1, r: this.room, t: 'answer', sdp: this.pc.localDescription.sdp, ts: Date.now() },
        this.key,
        this.room
      );
      if (!this.ghToken) throw new Error('X422_GH_TOKEN_REQUIRED');
      const post = await this._postComment(issueNum, 'answer', encAns);
      this._log(`Answer posted in ${post.ms} ms (Issue #${issueNum})`);
      await readyP;
      return {
        room: this.room,
        issueNumber: issueNum,
        iceMs: ice.ms,
        pollMs: offerRes.pollMs,
        postMs: post.ms,
        totalMs: Math.round((performance.now() - t0) * 10) / 10,
      };
    }

    async createOffer() {
      await this.verifyKey();
      try { await this.loadConfig(); } catch {}
      this._initPeer('host');
      const offer = await this.pc.createOffer();
      await this.pc.setLocalDescription(offer);
      const ice = await waitForIce(this.pc, 1200);
      const token = await encryptSignal(
        { v: 1, r: this.room, t: 'offer', sdp: this.pc.localDescription.sdp, ts: Date.now() },
        this.key,
        this.room
      );
      return { token, room: this.room, iceMs: ice.ms };
    }

    async acceptOffer(offerToken) {
      await this.verifyKey();
      try { await this.loadConfig(); } catch {}
      const offer = await decryptSignal(offerToken, this.key, this.room);
      this._initPeer('join');
      await this.pc.setRemoteDescription({ type: 'offer', sdp: offer.sdp });
      const answer = await this.pc.createAnswer();
      await this.pc.setLocalDescription(answer);
      const ice = await waitForIce(this.pc, 1200);
      const token = await encryptSignal(
        { v: 1, r: this.room, t: 'answer', sdp: this.pc.localDescription.sdp, ts: Date.now() },
        this.key,
        this.room
      );
      return { token, room: this.room, iceMs: ice.ms };
    }

    async acceptAnswer(answerToken) {
      await this.verifyKey();
      if (!this.pc) throw new Error('X422_NO_ACTIVE_HOST');
      const ans = await decryptSignal(answerToken, this.key, this.room);
      await this.pc.setRemoteDescription({ type: 'answer', sdp: ans.sdp });
      return { room: this.room };
    }

    send(data) {
      if (!this.reliableCh || this.reliableCh.readyState !== 'open') {
        throw new Error('X422_NOT_CONNECTED');
      }
      const id = `m-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const t = performance.now();
      const promise = new Promise((resolve, reject) => {
        this._pending.set(id, { t, resolve, reject });
      });
      this.reliableCh.send(JSON.stringify({ k: 'm', id, p: data, t }));
      return { id, promise };
    }

    sendFast(data) {
      if (this.fastCh?.readyState === 'open') {
        this.fastCh.send(JSON.stringify({ k: 'f', p: data, t: performance.now() }));
        return true;
      }
      return false;
    }

    async kvSet(key, value) {
      await this.verifyKey();
      await this.loadConfig();
      if (!this.ghToken) throw new Error('X422_GH_TOKEN_REQUIRED');
      const url = `https://api.github.com/repos/${this.repo}/contents/docs/api/kv.json`;
      const getRes = await fetch(url, { headers: this._ghHeaders(), cache: 'no-store' });
      if (!getRes.ok) throw new Error(`X422_KV_READ_${getRes.status}`);
      const meta = await getRes.json();
      const kv = JSON.parse(b64ToUtf8(meta.content));
      kv[String(key)] = { value, updated_utc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') };
      const t0 = performance.now();
      const putRes = await fetch(url, {
        method: 'PUT',
        headers: this._ghHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          message: `x422: kv_set ${key} [skip ci]`,
          content: utf8ToB64(JSON.stringify(kv, null, 2) + '\n'),
          sha: meta.sha,
        }),
      });
      const ms = Math.round((performance.now() - t0) * 10) / 10;
      if (!putRes.ok) throw new Error(`X422_KV_WRITE_${putRes.status}`);
      const out = await putRes.json();
      return { ok: true, writeMs: ms, commitSha: out.commit?.sha };
    }

    close() {
      this._cleanupPeerOnly();
      this._emit('close', { room: this.room });
    }
  }

  X422Client._crypto = { encryptSignal, decryptSignal, sha256Hex };
  globalThis.X422Client = X422Client;
})();
