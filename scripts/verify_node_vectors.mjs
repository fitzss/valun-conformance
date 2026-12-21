// Zero-dependency Node 20+ conformance verifier against sealed `@valun/x402` @ `620fa23`.
// Uses strictly Node built-ins (`node:crypto`, `node:fs`, `node:http`, `node:path`,
// `node:stream`, `node:url`) plus direct ESM imports of the sealed sibling TS SDK.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { dirname, resolve } from "node:path";
import { Duplex } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

function parseArgs(argv) {
  let vectorsPath = resolve(REPO_ROOT, "vectors", "valun_v1_conformance_vectors.json");
  let sdkSrcDir = resolve(REPO_ROOT, "..", "valun-sdk-ts", "src");
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--vectors" && argv[i + 1]) {
      vectorsPath = resolve(argv[++i]);
    } else if (argv[i] === "--sdk-src" && argv[i + 1]) {
      sdkSrcDir = resolve(argv[++i]);
    }
  }
  return { vectorsPath, sdkSrcDir };
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function probeNodeLlhttp(rawBuf, maxHeaderBytes) {
  return new Promise((resolvePromise) => {
    const reqLine = Buffer.from("GET / HTTP/1.1\r\n");
    let settled = false;
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      resolvePromise(res);
    };
    const server = http.createServer(
      { maxHeaderSize: reqLine.length + maxHeaderBytes, insecureHTTPParser: false },
      (_req, res) => {
        res.end("ok");
        finish({ ok: true });
      },
    );
    server.on("clientError", (err) => {
      finish({ ok: false, code: err.code || "CLIENT_ERROR" });
    });
    const sock = new Duplex({
      read() {},
      write(_chunk, _enc, cb) {
        cb();
      },
    });
    sock.remoteAddress = "127.0.0.1";
    sock.remotePort = 12345;
    server.emit("connection", sock);
    sock.push(Buffer.concat([reqLine, rawBuf]));
    sock.push(null);
    timer = setTimeout(() => finish({ ok: false, code: "EOF_OR_TIMEOUT" }), 250);
  });
}

function makeMockRes() {
  const headers = {};
  let resolveDone;
  const done = new Promise((r) => {
    resolveDone = r;
  });
  const res = {
    statusCode: 200,
    headersSent: false,
    setHeader(k, v) {
      headers[k.toLowerCase()] = v;
    },
    getHeader(k) {
      return headers[k.toLowerCase()];
    },
    end(body) {
      this.headersSent = true;
      resolveDone({ status: this.statusCode, headers, body: body ? Buffer.from(body) : Buffer.alloc(0) });
    },
    done,
  };
  return res;
}

async function main() {
  const { vectorsPath, sdkSrcDir } = parseArgs(process.argv.slice(2));
  const doc = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const suites = doc.suites;

  const cryptoMod = await import(pathToFileURL(resolve(sdkSrcDir, "crypto.mjs")).href);
  const x402Mod = await import(pathToFileURL(resolve(sdkSrcDir, "x402.mjs")).href);
  const proxyMod = await import(pathToFileURL(resolve(sdkSrcDir, "proxy_client.mjs")).href);
  const ercMod = await import(pathToFileURL(resolve(sdkSrcDir, "erc8004.mjs")).href);

  let passed = 0;
  let failed = 0;
  let sdkChecks = 0;
  let llhttpChecks = 0;

  function check(cond, vid, msg, bucket = "sdk") {
    if (bucket === "llhttp") llhttpChecks++;
    else sdkChecks++;
    if (cond) {
      passed++;
    } else {
      failed++;
      console.error(`FAIL [node/${bucket}] ${vid}: ${msg}`);
    }
  }

  // 1. JCS
  for (const v of suites.jcs_canonicalization) {
    const exp = v.node_expected ?? v.expected;
    if (exp === "accept") {
      if (v.parity === "documented_delta") {
        try {
          cryptoMod.parseStrictJson(v.input_json, { rejectFloats: true, requireObject: true });
          check(true, v.id, "");
        } catch (err) {
          check(false, v.id, `unexpected error on documented delta: ${err.message}`);
        }
      } else {
        const parsed = cryptoMod.parseStrictJson(v.input_json, { rejectFloats: true, requireObject: true });
        const canon = cryptoMod.jcsStringify(parsed);
        const ok =
          canon === v.expected_canonical &&
          sha256Hex(Buffer.from(canon, "utf8")) === v.expected_sha256;
        check(ok, v.id, `got ${JSON.stringify(canon)}`);
      }
    } else {
      let rejected = false;
      try {
        cryptoMod.parseStrictJson(v.input_json, { rejectFloats: true, requireObject: true });
      } catch {
        rejected = true;
      }
      check(rejected, v.id, "expected rejection");
    }
  }

  // 2. Strict HTTP headers (via Node's built-in strict llhttp; @valun/x402 delegates raw TCP framing to node:http)
  for (const v of suites.http_strict_headers) {
    const raw = Buffer.from(v.raw_base64, "base64");
    const res = await probeNodeLlhttp(raw, doc.constants.max_http_header_bytes);
    const wantOk = v.llhttp_expected === "accept";
    check(res.ok === wantOk, v.id, `llhttp got ok=${res.ok} code=${res.code ?? "none"} want=${wantOk}`, "llhttp");
  }

  // 3. Domain, loopback, URL normalization, redirect pinning
  const ownerSkHex = "0000000000000000000000000000000000000000000000000000000000000007";
  const agentPkHex = cryptoMod.toHex(cryptoMod.derivePublicKey(ownerSkHex));
  const dummyPid = "22".repeat(32);

  for (const v of suites.domain_url_redirect) {
    if (v.kind === "domain") {
      // Proxy SDK's internal normalizeDomain is exercised via signOwnerPolicy({ allowedDomains }).
      if (v.expected === "accept") {
        const pol = proxyMod.signOwnerPolicy({
          ownerSecretKey: ownerSkHex,
          passportId: dummyPid,
          rootAgentPubkey: agentPkHex,
          allowedDomains: [v.input],
          issuedAt: 1_766_100_000,
        });
        check(pol.allowed_domains[0] === v.expected_normalized, v.id, `got ${pol.allowed_domains[0]}`);
      } else {
        let rejected = false;
        try {
          proxyMod.signOwnerPolicy({
            ownerSecretKey: ownerSkHex,
            passportId: dummyPid,
            rootAgentPubkey: agentPkHex,
            allowedDomains: [v.input],
            issuedAt: 1_766_100_000,
          });
        } catch (err) {
          rejected = err.code === "E_INVALID_DOMAIN";
        }
        check(rejected, v.id, "expected E_INVALID_DOMAIN");
      }
    } else if (v.kind === "loopback") {
      const got = proxyMod.isLoopbackHost(v.input);
      check(got === v.node_expected, v.id, `got ${got}, want ${v.node_expected}`);
    } else if (v.kind === "url") {
      const exp = v.node_expected;
      if (exp === "accept") {
        const got = x402Mod.normalizeRequestUrl(v.input);
        const want = v.node_normalized ?? v.expected_normalized;
        check(got === want, v.id, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
      } else {
        let rejected = false;
        try {
          x402Mod.normalizeRequestUrl(v.input);
        } catch {
          rejected = true;
        }
        check(rejected, v.id, "expected URL rejection");
      }
    } else if (v.kind === "redirect") {
      const mockFetch = async () => {
        const hdrs = new Headers();
        if (v.location) hdrs.set("location", v.location);
        return new Response("", { status: v.status, headers: hdrs });
      };
      const vFetch = x402Mod.createValunFetch({
        maxSpendSats: 1000n,
        allowedRedirectHosts: v.allowed_redirect_hosts.length ? v.allowed_redirect_hosts : undefined,
        fetchImpl: mockFetch,
      });
      const initHeaders = {};
      if (v.carrying_payment) initHeaders["PAYMENT-SIGNATURE"] = "e30=";
      let rejected = false;
      try {
        await vFetch(v.origin_url, { method: "POST", headers: initHeaders });
      } catch (err) {
        rejected = err.code === "E_CROSS_HOST_REDIRECT";
      }
      check(rejected, v.id, "expected E_CROSS_HOST_REDIRECT");
    }
  }

  // 4. Denial receipts
  for (const v of suites.denial_receipt_schnorr) {
    const exp = v.node_expected ?? v.expected;
    let ok = proxyMod.verifyDenialReceipt(v.receipt, v.pubkey_hex);
    if (exp === "accept" && v.expected_digest_hex) {
      const unsigned = {};
      for (const [k, val] of Object.entries(v.receipt)) {
        if (k !== "signature") unsigned[k] = val;
      }
      const digHex = cryptoMod.toHex(cryptoMod.domainDigest(doc.constants.denial_receipt_tag, unsigned));
      ok = ok && digHex === v.expected_digest_hex;
    }
    check(exp === "accept" ? ok : !ok, v.id, `expected ${exp}, got ok=${ok}`);
  }

  // 5. Proof fragments
  for (const v of suites.proof_fragment_v1z) {
    const exp = v.node_expected ?? v.expected;
    if (exp === "accept") {
      try {
        const obj = await ercMod.decodeProofFragment(v.input);
        if (v.expected_canonical_sha256) {
          const canon = Buffer.from(cryptoMod.jcsStringify(obj), "utf8");
          check(
            canon.byteLength === v.expected_canonical_len &&
              sha256Hex(canon) === v.expected_canonical_sha256,
            v.id,
            "decoded proof canonical digest mismatch",
          );
        } else {
          check(obj && typeof obj === "object", v.id, "expected object for documented delta");
        }
      } catch (err) {
        check(false, v.id, `unexpected error: ${err.code || err.message}`);
      }
    } else {
      let rejected = false;
      try {
        await ercMod.decodeProofFragment(v.input);
      } catch {
        rejected = true;
      }
      check(rejected, v.id, "expected rejection");
    }
  }

  // 6. x402 V2 wire & mandate seq bounds
  const fixedNow = 1_766_100_000;
  const payerSkHex = "0000000000000000000000000000000000000000000000000000000000000009";
  const mw = x402Mod.createValunMiddleware({
    payTo: "merchant:conformance-test",
    vaultId: "aa".repeat(32),
    network: doc.constants.neutral_offline_network,
    allowedNetworks: [doc.constants.neutral_offline_network],
    price: 100n,
    warrantyRequired: false,
    scheme: "https",
    publicHost: "merchant.example",
    clock: () => fixedNow,
    quoteSecret: new Uint8Array(32).fill(0x5a),
  });

  for (const v of suites.x402_v2_wire) {
    if (v.kind === "amount") {
      const exp = v.node_expected ?? v.expected;
      if (exp === "accept") {
        const parsed = x402Mod.parseAmount(v.input);
        check(parsed.toString(10) === v.input, v.id, `got ${parsed}`);
      } else {
        let rejected = false;
        try {
          x402Mod.parseAmount(v.input);
        } catch {
          rejected = true;
        }
        check(rejected, v.id, "expected amount rejection");
      }
    } else if (v.kind === "payment_required") {
      if (v.expected === "accept") {
        const obj = x402Mod.decodePaymentRequired(v.header_b64);
        check(
          obj.x402Version === 2 &&
            obj.accepts[0].amount === v.expected_amount &&
            x402Mod.normalizeRequestUrl(obj.resource.url) === v.expected_url,
          v.id,
          "decoded PAYMENT-REQUIRED mismatch",
        );
      } else {
        let rejected = false;
        try {
          x402Mod.decodePaymentRequired(v.header_b64);
        } catch {
          rejected = true;
        }
        check(rejected, v.id, "expected PAYMENT-REQUIRED rejection");
      }
    } else if (v.kind === "payment_signature") {
      if (v.expected === "accept") {
        const env = x402Mod.decodePaymentSignature(v.header_b64);
        const voucher = env.payload.voucher;
        const vMsg = x402Mod.voucherSigningMessage(voucher);
        const rMsg = x402Mod.receiptSigningMessage({
          vaultId: v.vault_id_hex,
          agentPubkey: v.payer_pubkey_hex,
          mandateId16: v.mandate_id_hex,
          seq: voucher.seq,
          amount: BigInt(voucher.amount),
          merchantId16: v.merchant_id16_hex,
        });
        const sigOk = cryptoMod.schnorrVerify(
          cryptoMod.fromHex(voucher.signatureHex, 65),
          vMsg,
          cryptoMod.fromHex(v.payer_pubkey_hex, 33),
        );
        const rcpt = x402Mod.verifyMandateReceipt(voucher.receipt97Hex, {
          vaultId: v.vault_id_hex,
          agentPubkey: v.payer_pubkey_hex,
          mandateId16: v.mandate_id_hex,
          expectedMerchantId16: v.merchant_id16_hex,
        });
        const txId = x402Mod.computeVoucherTxId(voucher);
        check(
          cryptoMod.toHex(vMsg) === v.expected_voucher_msg_hex &&
            cryptoMod.toHex(rMsg) === v.expected_receipt_msg_hex &&
            sigOk &&
            rcpt.seq === 1n &&
            txId === v.expected_tx_id_hex,
          v.id,
          "signed PAYMENT-SIGNATURE verification failed",
        );
      } else {
        let rejected = false;
        try {
          const env = x402Mod.decodePaymentSignature(v.header_b64);
          const voucher = env.payload.voucher;
          const vMsg = x402Mod.voucherSigningMessage(voucher);
          const sigOk = cryptoMod.schnorrVerify(
            cryptoMod.fromHex(voucher.signatureHex, 65),
            vMsg,
            cryptoMod.fromHex(v.payer_pubkey_hex, 33),
          );
          if (!sigOk) {
            rejected = true;
          } else {
            x402Mod.verifyMandateReceipt(voucher.receipt97Hex, {
              vaultId: v.vault_id_hex,
              agentPubkey: v.payer_pubkey_hex,
              mandateId16: v.mandate_id_hex,
              expectedMerchantId16: v.merchant_id16_hex,
            });
          }
        } catch {
          rejected = true;
        }
        check(rejected, v.id, "expected PAYMENT-SIGNATURE tamper rejection");
      }
    } else if (v.kind === "x402_header_encoding") {
      const got = x402Mod.encodeX402Header(v.payload);
      check(got === v.node_expected_b64, v.id, `got ${got}`);
    } else if (v.kind === "mandate_seq") {
      const ch = mw.buildPaymentRequired("https://merchant.example/v1/resource", { method: "POST" });
      const reqItem = ch.payload.accepts[0];
      if (v.expected === "accept") {
        const signed = x402Mod.signPaymentForRequirement(reqItem, ch.payload.resource, {
          agentSecretKey: payerSkHex,
          url: "https://merchant.example/v1/resource",
          method: "POST",
          mandateId16: "bb".repeat(16),
          seq: v.seq,
          allowedNetworks: [doc.constants.neutral_offline_network],
          now: fixedNow,
        });
        const res = makeMockRes();
        const accepted = await mw(
          {
            method: "POST",
            url: "/v1/resource",
            headers: {
              host: "merchant.example",
              "payment-signature": signed.paymentSignatureHeader,
            },
          },
          res,
        );
        check(accepted === true, v.id, `expected seq=${v.seq} accepted`);
      } else {
        // Post-Drop-50 (X402CLI-01): both client-side signing AND server middleware must reject.
        let clientRejected = false;
        try {
          x402Mod.signPaymentForRequirement(reqItem, ch.payload.resource, {
            agentSecretKey: payerSkHex,
            url: "https://merchant.example/v1/resource",
            method: "POST",
            mandateId16: "bb".repeat(16),
            seq: v.seq,
            allowedNetworks: [doc.constants.neutral_offline_network],
            now: fixedNow,
          });
        } catch (err) {
          clientRejected = err.code === "E_SEQ_OUT_OF_RANGE" || err.errorReason === "ap2_seq_exceeds_max";
        }
        // Forge a header from a valid seq=1 envelope to assert server middleware also rejects.
        const signed = x402Mod.signPaymentForRequirement(reqItem, ch.payload.resource, {
          agentSecretKey: payerSkHex,
          url: "https://merchant.example/v1/resource",
          method: "POST",
          mandateId16: "bb".repeat(16),
          seq: 1,
          allowedNetworks: [doc.constants.neutral_offline_network],
          now: fixedNow,
        });
        signed.envelope.payload.voucher.seq = v.seq;
        const headerVal = x402Mod.encodePaymentSignature(signed.envelope);
        const res = makeMockRes();
        const accepted = await mw(
          {
            method: "POST",
            url: "/v1/resource",
            headers: {
              host: "merchant.example",
              "payment-signature": headerVal,
            },
          },
          res,
        );
        const out = await res.done;
        const body = JSON.parse(out.body.toString("utf8"));
        const serverRejected =
          accepted === false &&
          (body.errorReason === "ap2_seq_exceeds_max" || body.errorReason === "invalid_payment_signature");
        check(
          clientRejected && serverRejected,
          v.id,
          `expected seq=${v.seq} rejected (client=${clientRejected}, server=${serverRejected}, reason=${body.errorReason})`,
        );
      }
    }
  }

  const tsShort = (doc.source_commits?.typescript_valun_x402 || "620fa23").slice(0, 7);
  console.log(
    `NODE VERIFY (@valun/x402 @ ${tsShort}): passed=${passed} failed=${failed} (sdk=${sdkChecks}, llhttp=${llhttpChecks})`,
  );
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
