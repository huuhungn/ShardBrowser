import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { createSocket } from "node:dgram";
import { probeUdp } from "../dist/proxy.js";

/** A SOCKS5 server on loopback whose UDP relay drops the first `lost` datagrams. */
async function socks5(t, lost) {
  const relay = createSocket("udp4");
  await new Promise((r) => relay.bind(0, "127.0.0.1", r));
  const seen = [];
  relay.on("message", (msg, from) => {
    seen.push(msg);
    if (seen.length <= lost) return;
    const stun = Buffer.from(msg.subarray(10));
    stun[0] = 0x01; stun[1] = 0x01; // Binding Success with the caller's own transaction id
    relay.send(Buffer.concat([msg.subarray(0, 10), stun]), from.port, from.address);
  });
  const server = createServer((c) => {
    c.on("error", () => {});
    c.once("data", () => {
      c.write(Buffer.from([5, 0]));
      c.once("data", () => {
        const reply = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
        reply.writeUInt16BE(relay.address().port, 8);
        c.write(reply);
      });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { relay.close(); server.close(); });
  return { proxy: { scheme: "socks5", host: "127.0.0.1", port: server.address().port }, seen };
}

test("one lost datagram does not read as a proxy without UDP", async (t) => {
  const { proxy, seen } = await socks5(t, 1);
  assert.equal(typeof (await probeUdp(proxy, 2000)), "number");
  assert.equal(seen.length, 2);
});

test("a relay that never answers still reads as no UDP", async (t) => {
  const { proxy, seen } = await socks5(t, Infinity);
  assert.equal(await probeUdp(proxy, 800), null);
  assert.equal(seen.length, 3);
});
