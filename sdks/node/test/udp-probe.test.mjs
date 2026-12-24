import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { createSocket } from "node:dgram";
import { probeUdp } from "../dist/proxy.js";

/** A SOCKS5 server on loopback whose UDP relay handles request number n with `answer(n)`: "ok", "bad" or null. */
async function socks5(t, answer, { chatty = false, port } = {}) {
  const relay = createSocket("udp4");
  await new Promise((r) => relay.bind(0, "127.0.0.1", r));
  const seen = [];
  relay.on("message", (msg, from) => {
    seen.push(msg);
    const how = answer(seen.length);
    if (how === "bad") relay.send(Buffer.from("noise"), from.port, from.address);
    peer = from;
    if (how === "ok") success(msg);
  });
  let peer;
  // Binding Success with the caller's own transaction id.
  const success = (msg) => {
    const stun = Buffer.from(msg.subarray(10));
    stun[0] = 0x01; stun[1] = 0x01;
    relay.send(Buffer.concat([msg.subarray(0, 10), stun]), peer.port, peer.address);
  };
  const server = createServer((c) => {
    c.on("error", () => {});
    c.once("data", () => {
      c.write(Buffer.from([5, 0]));
      c.once("data", () => {
        const reply = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]);
        reply.writeUInt16BE(port ?? relay.address().port, 8);
        c.write(reply);
        if (chatty) setTimeout(() => c.write("more"), 50);
      });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => { relay.close(); server.close(); });
  return { late: () => success(seen[0]), proxy: { scheme: "socks5", host: "127.0.0.1", port: server.address().port }, seen };
}

test("one lost datagram does not read as a proxy without UDP", async (t) => {
  const { proxy, seen } = await socks5(t, (n) => (n === 1 ? null : "ok"));
  assert.equal(typeof (await probeUdp(proxy, 2000)), "number");
  assert.ok(seen.length >= 2);
});

test("a relay that never answers still reads as no UDP", async (t) => {
  const { proxy, seen } = await socks5(t, () => null);
  assert.equal(await probeUdp(proxy, 800), null);
  assert.equal(seen.length, 3);
});

test("TCP data after the associate reply does not start a second round of requests", async (t) => {
  const { proxy, seen } = await socks5(t, () => null, { chatty: true });
  assert.equal(await probeUdp(proxy, 800), null);
  assert.equal(seen.length, 3);
});

test("a relay on port 0 reads as no UDP", async (t) => {
  const { proxy } = await socks5(t, () => "ok", { port: 0 });
  assert.equal(await probeUdp(proxy, 800), null);
});

test("a wrong answer does not end the wait for requests still on their way", async (t) => {
  // 1 is lost, 2 and 3 get noise at once, and the answer to 1 arrives late.
  const { proxy, seen, late } = await socks5(t, (n) => (n === 1 ? null : "bad"));
  const probe = probeUdp(proxy, 2000);
  while (seen.length < 3) await new Promise((r) => setTimeout(r, 10));
  setTimeout(late, 100);
  assert.equal(typeof (await probe), "number");
});

test("a relay that answers only noise is given up on without waiting out the timeout", async (t) => {
  const { proxy } = await socks5(t, () => "bad");
  const started = Date.now();
  assert.equal(await probeUdp(proxy, 5000), null);
  assert.ok(Date.now() - started < 1200);
});
