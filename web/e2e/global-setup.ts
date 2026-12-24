import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const REPO_ROOT = resolve(import.meta.dirname, "../..");
const BENCH_TOKEN = "oap-e2e-cold-startup-probe-token";

function reserveLoopbackPort(): Promise<number> {
  return new Promise((resolvePort, reject) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate loopback port"));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
    srv.on("error", reject);
  });
}

function probeHealth(port: number): Promise<boolean> {
  return new Promise((resolveProbe) => {
    const req = http.get(
      {
        host: "127.0.0.1",
        port,
        path: "/api/v1/health",
        headers: { Authorization: `Bearer ${BENCH_TOKEN}` },
      },
      (res) => {
        res.resume();
        resolveProbe(res.statusCode === 200);
      },
    );
    req.on("error", () => resolveProbe(false));
  });
}

async function measureColdStartupOnce(binPath: string): Promise<number> {
  const port = await reserveLoopbackPort();
  const stateDir = mkdtempSync(join(tmpdir(), "oap-e2e-cold-"));
  const t0 = performance.now();
  const proc = spawn(
    binPath,
    [
      "server",
      "--listen",
      `127.0.0.1:${port}`,
      "--state-dir",
      stateDir,
      "--auth-token-env",
      "OAP_E2E_BENCH_TOKEN",
      "--tick-interval",
      "0s",
    ],
    {
      env: { ...process.env, PATH: "/usr/bin:/bin", OAP_E2E_BENCH_TOKEN: BENCH_TOKEN },
      stdio: "ignore",
    },
  );
  try {
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if (await probeHealth(port)) {
        return performance.now() - t0;
      }
      await new Promise((r) => setTimeout(r, 2));
    }
    throw new Error(`oap server failed cold-startup health probe on 127.0.0.1:${port}`);
  } finally {
    if (proc.exitCode === null && !proc.killed) {
      proc.kill("SIGTERM");
      await new Promise<void>((done) => {
        const timer = setTimeout(() => {
          proc.kill("SIGKILL");
          done();
        }, 2000);
        proc.once("exit", () => {
          clearTimeout(timer);
          done();
        });
      });
    }
    rmSync(stateDir, { recursive: true, force: true });
  }
}

export default async function globalSetup(): Promise<() => void> {
  let compiledBinDir = "";
  let binPath = process.env.OAP_E2E_BIN ?? "";
  if (!binPath) {
    compiledBinDir = mkdtempSync(join(tmpdir(), "oap-e2e-bin-"));
    binPath = join(compiledBinDir, "oap");
    const build = spawnSync(
      "go",
      ["build", "-trimpath", "-buildvcs=false", "-o", binPath, "./cmd/oap"],
      {
        cwd: REPO_ROOT,
        env: {
          ...process.env,
          CGO_ENABLED: "0",
          GOMAXPROCS: process.env.GOMAXPROCS ?? "2",
          TMPDIR: "/tmp",
          GOTMPDIR: "/tmp",
        },
        encoding: "utf-8",
      },
    );
    if (build.status !== 0) {
      rmSync(compiledBinDir, { recursive: true, force: true });
      throw new Error(`Failed to compile oap static binary:\n${build.stdout}\n${build.stderr}`);
    }
    process.env.OAP_E2E_BIN = binPath;
  }

  // Measure uncontended 3-sample cold startup median before parallel Chromium workers spawn.
  const samples: number[] = [];
  for (let i = 0; i < 3; i++) {
    samples.push(await measureColdStartupOnce(binPath));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  process.env.OAP_E2E_COLD_STARTUP_MEDIAN_MS = sorted[1].toFixed(2);
  process.env.OAP_E2E_COLD_STARTUP_SAMPLES_MS = samples.map((s) => s.toFixed(2)).join(",");

  return () => {
    if (compiledBinDir) {
      rmSync(compiledBinDir, { recursive: true, force: true });
    }
  };
}
