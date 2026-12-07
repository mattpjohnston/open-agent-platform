declare module "node:crypto" {
  export interface Hash {
    update(data: string, inputEncoding: "utf8"): this;
    digest(encoding: "hex"): string;
  }
  export function createHash(algorithm: "sha256"): Hash;
}

declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare module "node:path" {
  export function dirname(p: string): string;
  export function join(...paths: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

declare const process: {
  readonly argv: readonly string[];
  readonly stdout: { write(chunk: string): boolean };
};
