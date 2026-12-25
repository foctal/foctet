import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { chromium } from "playwright-core";

const browserDir = resolve(import.meta.dirname);
const repoDir = resolve(browserDir, "../../..");
const wasmDir = resolve(browserDir, "../..");
const quion = process.argv.includes("--quion");
const example = quion ? "webtrans_quion_datagram_split" : "webtrans_datagram_split";
const feature = quion ? "transport-webtrans-quion" : "transport-webtrans";
const children = [];
let browser;

function start(command, args, cwd) {
  const child = spawn(command, args, { cwd, stdio: "inherit" });
  children.push(child);
  return child;
}

function run(command, args, cwd) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd, stdio: "inherit" });
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolvePromise();
      else reject(new Error(`${command} exited with ${code}`));
    });
  });
}

async function waitForHttp(url) {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // The process is still starting.
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 500));
  }
  throw new Error(`timed out waiting for ${url}`);
}

try {
  if (process.platform === "win32") {
    const gitOpenSsl = resolve(process.env.ProgramFiles ?? "C:/Program Files", "Git/usr/bin/openssl.exe");
    if (!process.env.OPENSSL_BIN && existsSync(gitOpenSsl)) {
      process.env.OPENSSL_BIN = gitOpenSsl;
    }
    await run("pwsh.exe", ["-NoProfile", "-File", "devcert/generate.ps1"], repoDir);
  } else {
    await run("bash", ["devcert/generate.sh"], repoDir);
  }
  await run(
    "wasm-pack",
    ["build", "--target", "web", "--out-dir", "pkg-web"],
    wasmDir,
  );
  await run(
    "cargo",
    [
      "build",
      "-p",
      "foctet-transport",
      "--example",
      example,
      "--locked",
      "--features",
      feature,
    ],
    repoDir,
  );
  start(
    resolve(repoDir, process.env.CARGO_TARGET_DIR ?? "target", `debug/examples/${example}`),
    [
      "--role",
      "server",
      "--addr",
      "127.0.0.1:4470",
      "--tls-cert",
      "devcert/localhost.crt",
      "--tls-key",
      "devcert/localhost.key",
      "--drop-first-reply",
      "--reorder-reply-pairs",
    ],
    repoDir,
  );
  start("node", ["examples/browser/serve.mjs", "8011"], wasmDir);
  await waitForHttp("http://127.0.0.1:8011/examples/browser/webtransport.html");
  await new Promise((resolvePromise) => setTimeout(resolvePromise, 1_000));

  const executablePath = process.env.CHROME_PATH ?? process.env.CHROME_BIN;

  browser = await chromium.launch({
    ...(executablePath ? { executablePath } : { channel: "chrome" }),
    headless: true,
    args: ["--enable-quic", "--origin-to-force-quic-on=127.0.0.1:4470"],
  });
  const page = await browser.newPage();
  page.on("console", (message) => console.log(`[browser] ${message.text()}`));
  await page.goto("http://127.0.0.1:8011/examples/browser/index.html");
  await page.waitForFunction(() => window.__FOCTET_RESULT__ !== undefined);
  const sdkResult = await page.evaluate(() => window.__FOCTET_RESULT__);
  if (sdkResult.failed !== 0 || sdkResult.passed === 0) {
    throw new Error(`browser SDK failed: ${JSON.stringify(sdkResult)}`);
  }
  console.log(`PASS browser SDK: ${sdkResult.passed} checks`);
  await page.goto("http://127.0.0.1:8011/examples/browser/webtransport.html");
  const hash = (await readFile(resolve(repoDir, "devcert/localhost.hex"), "utf8")).trim();
  await page.locator("#hash").fill(hash);

  for (let run = 0; run < 2; run += 1) {
    await page.locator("#run").click();
    await page.waitForFunction(
      () => window.__FOCTET_RESULT__ !== undefined,
      null,
      { timeout: 30_000 },
    );
    const result = await page.evaluate(() => window.__FOCTET_RESULT__);
    if (result.failed !== 0) {
      const details = await page.locator("#results").innerText();
      throw new Error(
        `browser run ${run} failed: ${JSON.stringify(result)}\n${details}`,
      );
    }
    console.log(`PASS WebTransport run ${run}: ${result.passed} checks`);
    // Clear the previous machine-readable result so the second run proves a
    // fresh WebTransport connection and authenticated session.
    await page.evaluate(() => {
      window.__FOCTET_RESULT__ = undefined;
    });
    if (run === 0) {
      await page.evaluate(async (hashHex) => {
        const hash = new Uint8Array(32);
        for (let index = 0; index < 32; index += 1) {
          hash[index] = Number.parseInt(hashHex.slice(index * 2, index * 2 + 2), 16);
        }
        const cancelled = new WebTransport("https://127.0.0.1:4470/", {
          serverCertificateHashes: [{ algorithm: "sha-256", value: hash }],
        });
        await cancelled.ready;
        cancelled.close({ closeCode: 0, reason: "cancellation test" });
        await cancelled.closed;
      }, hash);
    }
  }
} finally {
  await browser?.close();
  for (const child of children.reverse()) {
    if (child.exitCode === null) child.kill("SIGTERM");
  }
}
