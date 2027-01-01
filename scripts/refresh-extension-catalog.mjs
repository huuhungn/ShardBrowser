// Rebuilds the extension market's picks from the Chrome Web Store's own pages:
// every id is checked there, and name, description, icon, rating and users are
// what the store says today. Run it by hand: node scripts/refresh-extension-catalog.mjs
import { writeFileSync } from "node:fs";

/** Category → store ids, in the order the market shows them. */
const PICKS = {
  etsy: [
    "oeicpkgdngoghobnbjngekclpcmpgpij", // EverBee
    "nhbghfidknjdblpfcmkkdpcfigkkpgpi", // Alura
    "ojpjhokkdobplphppdfkilmehobkojke", // eRank
    "pmpgnefoilpinnblccjddomajohmbpko", // EHunt
    "bmejkpgaonmggfkbmbljdiapjnpbopcp", // Toolsy
    "jfggklhockfpfikcomohaphgokpadfdd", // ProfitTree
  ],
  amazon: [
    "ahclfnpmodphlaiidnpjlkndabpnihea", // PrettyMerch
    "hmckjkoaomjipiplhjmihgdjgkjedfjg", // Merch Dominator
    "neebplgakaahbhdphmkckjjcegoiijjo", // Keepa
    "njmehopjdpcckochcggncklnlmikcbnb", // Helium 10
  ],
  shopify: [
    "hjbfbllnfhppnhjdhhbmjabikmkfekgf", // Koala Inspector
    "lppbajkahdbbadheilijoeegnfndhlab", // PPSPY
    "gppongmhjkpfnbhagpmjfkannfbllamg", // Wappalyzer
    "hoklmmgfnpapgjgcpechhaamimifchmp", // Similarweb
    "hbapdpeemoojbophdfndmlgdhppljgmp", // Keywords Everywhere
  ],
  ads: [
    "gklhghenemaeogngbnjdheklnnonajoc", // Minea
    "okieokifcnnigcgceookjighhplbhcip", // Denote
    "niepmhdjjdggogblnljbdflekfohknmc", // AdLibNote
    "penohjgblobinadflplocjekaclnoemh", // KOLSprite
    "napmaafilgfpfohgpjokahilhgmkkfjo", // EchoTik
  ],
  design: [
    "mojcdcedhidldcgaokbelcmffoaengkj", // Fatkun image downloader
    "dbjbempljhcmhlfpfacalomonjpalpko", // ImageAssistant
    "lidlocdecbjopdnblcplkgcojdnngdif", // Remove background
    "bhlhnicpbhignbdhedgjhgdocnmhomnp", // ColorZilla
    "jabopobgcpjmedljpbcaablpmlmfcogm", // WhatFont
    "fdpohaocaechififmbbbbbknoalclacl", // GoFullPage
  ],
  work: [
    "ddkjiahejlhfcafbddmgiahcphecmpfh", // uBlock Origin Lite
    "aapbdbdomjkkjkaonfhkkikfgjllcleb", // Google Translate
    "nngceckbapebfimnlniiiahkandclblb", // Bitwarden
    "hlkenndednhfkekhgcdicdfddnkalmdm", // Cookie-Editor
    "jinjaccalgkegednnccohejagnlnfdag", // Violentmonkey
    "hgeljhfekpckiiplhkigfehkdpldcggm", // Auto Refresh Plus
  ],
};

const DATA = /AF_initDataCallback\(\{key: 'ds:\d+'.*?data:(.*?), sideChannel/gs;

function find(node, id) {
  if (!Array.isArray(node)) return null;
  if (node[0] === id && typeof node[2] === "string") return node;
  for (const child of node) {
    const hit = find(child, id);
    if (hit) return hit;
  }
  return null;
}

async function item(id, lang) {
  const res = await fetch(`https://chromewebstore.google.com/detail/${id}?hl=${lang}`, {
    headers: { "user-agent": "Mozilla/5.0 Chrome/159.0.0.0" },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`${id}: HTTP ${res.status}`);
  for (const [, json] of (await res.text()).matchAll(DATA)) {
    const hit = find(JSON.parse(json), id);
    if (hit) return hit;
  }
  throw new Error(`${id}: not in the Web Store`);
}

const pick = async (category, id) => {
  const [en, vi] = await Promise.all([item(id, "en"), item(id, "vi")]);
  const manifest = JSON.parse(en[18]);
  if (manifest.theme || manifest.app) throw new Error(`${id}: not an extension`);
  return {
    id, category, name: en[2], description: { en: en[6], vi: vi[6] },
    icon_url: en[1], rating: en[3] ?? null, ratings: en[4] ?? 0, users: en[14] ?? 0,
  };
};

const all = Object.entries(PICKS).flatMap(([category, ids]) => ids.map((id) => [category, id]));
const out = [];
while (all.length) out.push(...await Promise.all(all.splice(0, 6).map(([c, id]) => pick(c, id))));
writeFileSync(
  new URL("../src/entities/extension/model/catalog.json", import.meta.url),
  JSON.stringify(out, null, 2) + "\n",
);
console.log(`${out.length} picks written`);
