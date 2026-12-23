// Shared minimal MQTT 3.1.1 over WebSocket client + Web Crypto HMAC-SHA256 helper.
(function (global) {
  class MiniMQTTWS {
    constructor(url, opts = {}) {
      this.url = url;
      this.onConnect = opts.onConnect || (() => {});
      this.onMessage = opts.onMessage || (() => {});
      this.onStatus = opts.onStatus || (() => {});
      this.pktId = 1;
      this.rxBuf = new Uint8Array(0);
      this.connect();
    }

    encStr(s) {
      const b = new TextEncoder().encode(s);
      const out = new Uint8Array(2 + b.length);
      out[0] = (b.length >> 8) & 0xff;
      out[1] = b.length & 0xff;
      out.set(b, 2);
      return out;
    }

    encRemLen(len) {
      const out = [];
      do {
        let digit = len % 128;
        len = Math.floor(len / 128);
        if (len > 0) digit |= 0x80;
        out.push(digit);
      } while (len > 0);
      return new Uint8Array(out);
    }

    packet(typeFlags, body) {
      const rem = this.encRemLen(body.length);
      const out = new Uint8Array(1 + rem.length + body.length);
      out[0] = typeFlags;
      out.set(rem, 1);
      out.set(body, 1 + rem.length);
      return out;
    }

    concat(arrays) {
      const total = arrays.reduce((a, b) => a + b.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const a of arrays) {
        out.set(a, off);
        off += a.length;
      }
      return out;
    }

    connect() {
      this.rxBuf = new Uint8Array(0);
      this.ws = new WebSocket(this.url, 'mqtt');
      this.ws.binaryType = 'arraybuffer';

      this.ws.onopen = () => {
        const cid = this.encStr('web-' + Math.random().toString(16).slice(2, 10));
        const proto = this.encStr('MQTT');
        const hdr = new Uint8Array([4, 0x02, 0, 30]);
        this.ws.send(this.packet(0x10, this.concat([proto, hdr, cid])));
      };

      this.ws.onmessage = (ev) => {
        const chunk = new Uint8Array(ev.data);
        this.rxBuf = this.concat([this.rxBuf, chunk]);

        while (this.rxBuf.length >= 2) {
          let mult = 1;
          let len = 0;
          let idx = 1;
          let complete = false;
          while (idx < this.rxBuf.length) {
            const b = this.rxBuf[idx++];
            len += (b & 0x7f) * mult;
            mult *= 128;
            if ((b & 0x80) === 0) {
              complete = true;
              break;
            }
          }
          if (!complete || this.rxBuf.length < idx + len) {
            break;
          }

          const type = this.rxBuf[0] >> 4;
          const flags = this.rxBuf[0];
          const end = idx + len;

          if (type === 2) {
            this.onStatus('MQTT: connected (' + (location.protocol === 'https:' ? 'WSS' : 'WS') + ')');
            if (this.pingTimer) clearInterval(this.pingTimer);
            this.pingTimer = setInterval(() => {
              if (this.ws.readyState === 1) {
                this.ws.send(new Uint8Array([0xc0, 0x00]));
              }
            }, 20000);
            this.onConnect(this);
          } else if (type === 3) {
            const tLen = (this.rxBuf[idx] << 8) | this.rxBuf[idx + 1];
            const topic = new TextDecoder().decode(this.rxBuf.slice(idx + 2, idx + 2 + tLen));
            const qos = (flags >> 1) & 0x03;
            let pStart = idx + 2 + tLen;
            if (qos > 0) pStart += 2;
            const payload = new TextDecoder().decode(this.rxBuf.slice(pStart, end));
            this.onMessage(topic, payload);
          }

          this.rxBuf = this.rxBuf.slice(end);
        }
      };

      this.ws.onclose = () => {
        if (this.pingTimer) clearInterval(this.pingTimer);
        this.onStatus('MQTT: reconnecting...');
        setTimeout(() => this.connect(), 1500);
      };
    }

    subscribe(topic) {
      if (!this.ws || this.ws.readyState !== 1) return;
      const id = this.pktId++;
      const pid = new Uint8Array([(id >> 8) & 0xff, id & 0xff]);
      const t = this.encStr(topic);
      const qos = new Uint8Array([0]);
      this.ws.send(this.packet(0x82, this.concat([pid, t, qos])));
    }

    unsubscribe(topic) {
      if (!this.ws || this.ws.readyState !== 1) return;
      const id = this.pktId++;
      const pid = new Uint8Array([(id >> 8) & 0xff, id & 0xff]);
      const t = this.encStr(topic);
      this.ws.send(this.packet(0xa2, this.concat([pid, t])));
    }

    publish(topic, payloadStr) {
      if (!this.ws || this.ws.readyState !== 1) return;
      const t = this.encStr(topic);
      const p = new TextEncoder().encode(payloadStr);
      this.ws.send(this.packet(0x30, this.concat([t, p])));
    }
  }

  async function hmacSHA256Hex(secret, message) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(secret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
    return Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  global.MiniMQTTWS = MiniMQTTWS;
  global.hmacSHA256Hex = hmacSHA256Hex;
})(window);
