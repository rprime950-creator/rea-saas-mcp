import { randomUUID } from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import yauzl from "yauzl";
import {
  computeDirectorySizeBytes,
  isWithinDir,
  type TenantWorkspacePaths,
} from "./sandbox.js";

const META_FILENAME = ".rea-saas-meta.json";

export interface ArtifactMetadata {
  readonly id: string;
  readonly filename: string;
  readonly kind: "file" | "archive";
  readonly virtualPath: string;
  readonly entryPath: string;
  readonly sizeBytes: number;
  readonly fileCount: number;
  readonly createdAt: string;
  readonly files?: readonly string[];
}

export class ArtifactError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "ArtifactError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface ArtifactStoreLimits {
  readonly maxUploadBytes: number;
  readonly maxUncompressedZipBytes: number;
  readonly maxZipEntries: number;
  readonly maxTenantStorageBytes: number;
  readonly maxArtifactsPerTenant: number;
}

function sanitizeFilename(raw: string): string {
  const base = path.basename(raw.replace(/\\/g, "/")).trim();
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, "_").replace(/^\.+/, "");
  if (!cleaned || cleaned === "." || cleaned === "..") {
    return "artifact.bin";
  }
  return cleaned.slice(0, 120);
}

function validateZipEntryPath(entryName: string): string | null {
  if (!entryName || entryName.includes("\0")) return null;
  const normalized = entryName.replace(/\\/g, "/");
  if (normalized.startsWith("/") || /^[a-zA-Z]:/.test(normalized)) {
    throw new ArtifactError(
      "zip_slip_detected",
      `Archive entry uses an absolute path: "${entryName}"`,
      400,
    );
  }
  const parts = normalized.split("/");
  if (parts.some((p) => p === "..")) {
    throw new ArtifactError(
      "zip_slip_detected",
      `Archive entry attempts path traversal: "${entryName}"`,
      400,
    );
  }
  // Ignore macOS metadata folders silently
  if (parts.includes("__MACOSX")) return null;
  const joined = path.posix.normalize(normalized);
  if (joined === "." || joined.startsWith("../") || path.posix.isAbsolute(joined)) {
    throw new ArtifactError(
      "zip_slip_detected",
      `Archive entry resolves outside extraction root: "${entryName}"`,
      400,
    );
  }
  return joined;
}

function isZipBuffer(filename: string, data: Buffer): boolean {
  const lower = filename.toLowerCase();
  if (lower.endsWith(".zip")) return true;
  // Local file header magic PK\x03\x04 — do NOT unpack .asar, .jar, etc. unless .zip
  if (lower.endsWith(".asar") || lower.endsWith(".map") || lower.endsWith(".js") || lower.endsWith(".mjs") || lower.endsWith(".cjs") || lower.endsWith(".json") || lower.endsWith(".html")) {
    return false;
  }
  return (
    data.length >= 4 &&
    data[0] === 0x50 &&
    data[1] === 0x4b &&
    data[2] === 0x03 &&
    data[3] === 0x04
  );
}

async function listFilesRelative(root: string, maxFiles = 200): Promise<string[]> {
  const result: string[] = [];
  async function walk(dir: string): Promise<void> {
    if (result.length >= maxFiles) return;
    const entries = await fsp.readdir(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name === META_FILENAME) continue;
      if (result.length >= maxFiles) return;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        result.push(path.relative(root, full).split(path.sep).join("/"));
      }
    }
  }
  await walk(root);
  return result;
}

async function extractZipSafely(
  zipBuffer: Buffer,
  targetDir: string,
  limits: { readonly maxUncompressedZipBytes: number; readonly maxZipEntries: number },
): Promise<{ totalBytes: number; fileCount: number }> {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(
      zipBuffer,
      { lazyEntries: true, decodeStrings: true, validateEntrySizes: true },
      (openErr, zipfile) => {
        if (openErr || !zipfile) {
          const msg = openErr?.message ?? "unknown error";
          const isPathViolation =
            /invalid relative path|absolute path|path traversal/i.test(msg);
          reject(
            new ArtifactError(
              isPathViolation ? "zip_slip_detected" : "invalid_zip",
              isPathViolation
                ? `Archive entry attempts unsafe path: ${msg}`
                : `Failed to open ZIP archive: ${msg}`,
              400,
            ),
          );
          return;
        }

        let entryCount = 0;
        let fileCount = 0;
        let totalBytes = 0;
        let settled = false;

        const fail = (err: Error) => {
          if (settled) return;
          settled = true;
          try {
            zipfile.close();
          } catch {
            // ignore close error
          }
          reject(err);
        };

        zipfile.on("error", (err) => {
          const isPathViolation =
            /invalid relative path|absolute path|path traversal/i.test(err.message);
          fail(
            new ArtifactError(
              isPathViolation ? "zip_slip_detected" : "invalid_zip",
              isPathViolation
                ? `Archive entry attempts unsafe path: ${err.message}`
                : `Corrupt ZIP archive: ${err.message}`,
              400,
            ),
          );
        });

        zipfile.on("end", () => {
          if (!settled) {
            settled = true;
            resolve({ totalBytes, fileCount });
          }
        });

        zipfile.on("entry", (entry: yauzl.Entry) => {
          if (settled) return;
          entryCount += 1;
          if (entryCount > limits.maxZipEntries) {
            fail(
              new ArtifactError(
                "zip_limit_exceeded",
                `Archive exceeds max entry count (${limits.maxZipEntries})`,
                413,
              ),
            );
            return;
          }

          // Reject symlink entries (Unix file mode S_IFLNK = 0o120000 stored in upper 16 bits of externalFileAttributes)
          const unixMode = (entry.externalFileAttributes >>> 16) & 0o170000;
          if (unixMode === 0o120000) {
            fail(
              new ArtifactError(
                "zip_symlink_denied",
                `Archive entry "${entry.fileName}" is a symbolic link, which is not permitted`,
                400,
              ),
            );
            return;
          }

          let relPath: string | null;
          try {
            relPath = validateZipEntryPath(entry.fileName);
          } catch (err) {
            fail(err as Error);
            return;
          }

          if (relPath === null || relPath.endsWith("/")) {
            if (relPath && relPath.endsWith("/")) {
              const dirPath = path.resolve(targetDir, relPath);
              if (!isWithinDir(targetDir, dirPath)) {
                fail(
                  new ArtifactError(
                    "zip_slip_detected",
                    `Directory entry escapes extraction root: "${entry.fileName}"`,
                    400,
                  ),
                );
                return;
              }
              fsp
                .mkdir(dirPath, { recursive: true })
                .then(() => zipfile.readEntry())
                .catch(fail);
              return;
            }
            zipfile.readEntry();
            return;
          }

          // Also skip internal metadata filename collisions
          if (path.posix.basename(relPath) === META_FILENAME) {
            zipfile.readEntry();
            return;
          }

          const destPath = path.resolve(targetDir, relPath);
          if (!isWithinDir(targetDir, destPath) || destPath === targetDir) {
            fail(
              new ArtifactError(
                "zip_slip_detected",
                `Archive entry escapes extraction root: "${entry.fileName}"`,
                400,
              ),
            );
            return;
          }

          if (entry.uncompressedSize + totalBytes > limits.maxUncompressedZipBytes) {
            fail(
              new ArtifactError(
                "zip_limit_exceeded",
                `Archive exceeds max uncompressed size (${limits.maxUncompressedZipBytes} bytes)`,
                413,
              ),
            );
            return;
          }

          zipfile.openReadStream(entry, async (streamErr, readStream) => {
            if (streamErr || !readStream) {
              fail(
                new ArtifactError(
                  "invalid_zip",
                  `Failed reading archive entry "${entry.fileName}": ${streamErr?.message ?? "unknown"}`,
                  400,
                ),
              );
              return;
            }

            try {
              await fsp.mkdir(path.dirname(destPath), { recursive: true });
            } catch (mkdirErr) {
              readStream.destroy();
              fail(mkdirErr as Error);
              return;
            }

            const writeStream = fs.createWriteStream(destPath, {
              flags: "wx",
              mode: 0o600,
            });
            let entryBytes = 0;

            readStream.on("data", (chunk: Buffer) => {
              entryBytes += chunk.length;
              totalBytes += chunk.length;
              if (totalBytes > limits.maxUncompressedZipBytes) {
                readStream.destroy();
                writeStream.destroy();
                fail(
                  new ArtifactError(
                    "zip_limit_exceeded",
                    `Archive exceeded max uncompressed size (${limits.maxUncompressedZipBytes} bytes) during extraction`,
                    413,
                  ),
                );
              }
            });

            readStream.on("error", (err) => {
              writeStream.destroy();
              fail(
                new ArtifactError(
                  "invalid_zip",
                  `Error decompressing "${entry.fileName}": ${err.message}`,
                  400,
                ),
              );
            });

            writeStream.on("error", (err) => {
              readStream.destroy();
              fail(err);
            });

            writeStream.on("finish", () => {
              if (settled) return;
              if (entryBytes < 0) {
                fail(new ArtifactError("invalid_zip", "Negative entry byte count", 400));
                return;
              }
              fileCount += 1;
              zipfile.readEntry();
            });

            readStream.pipe(writeStream);
          });
        });

        zipfile.readEntry();
      },
    );
  });
}

export class TenantArtifactStore {
  constructor(private readonly limits: ArtifactStoreLimits) {}

  async listArtifacts(workspace: TenantWorkspacePaths): Promise<ArtifactMetadata[]> {
    let entries: fs.Dirent[];
    try {
      entries = await fsp.readdir(workspace.artifactsDir, { withFileTypes: true });
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }

    const artifacts: ArtifactMetadata[] = [];
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const metaPath = path.join(workspace.artifactsDir, entry.name, META_FILENAME);
      try {
        const raw = await fsp.readFile(metaPath, "utf8");
        artifacts.push(JSON.parse(raw) as ArtifactMetadata);
      } catch {
        // Skip incomplete/unrecognized directories
      }
    }

    artifacts.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return artifacts;
  }

  async getArtifact(
    workspace: TenantWorkspacePaths,
    artifactId: string,
    includeFiles = true,
  ): Promise<ArtifactMetadata | null> {
    if (!/^[a-f0-9-]{8,64}$/i.test(artifactId)) {
      return null;
    }
    const dir = path.join(workspace.artifactsDir, artifactId);
    if (!isWithinDir(workspace.artifactsDir, dir) || dir === workspace.artifactsDir) {
      return null;
    }
    const metaPath = path.join(dir, META_FILENAME);
    try {
      const raw = await fsp.readFile(metaPath, "utf8");
      const meta = JSON.parse(raw) as ArtifactMetadata;
      if (!includeFiles) return meta;
      const files = await listFilesRelative(dir, 200);
      return { ...meta, files };
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  async deleteArtifact(
    workspace: TenantWorkspacePaths,
    artifactId: string,
  ): Promise<boolean> {
    if (!/^[a-f0-9-]{8,64}$/i.test(artifactId)) {
      return false;
    }
    const dir = path.join(workspace.artifactsDir, artifactId);
    if (!isWithinDir(workspace.artifactsDir, dir) || dir === workspace.artifactsDir) {
      return false;
    }
    try {
      await fsp.access(dir);
    } catch {
      return false;
    }
    await fsp.rm(dir, { recursive: true, force: true });
    return true;
  }

  async storeArtifact(
    workspace: TenantWorkspacePaths,
    params: {
      readonly filename: string;
      readonly data: Buffer;
      readonly extractZip?: boolean;
      readonly maxStorageBytesOverride?: number;
    },
  ): Promise<ArtifactMetadata> {
    if (params.data.length === 0) {
      throw new ArtifactError("empty_upload", "Uploaded artifact is empty", 400);
    }
    if (params.data.length > this.limits.maxUploadBytes) {
      throw new ArtifactError(
        "upload_too_large",
        `Upload exceeds max upload size (${this.limits.maxUploadBytes} bytes)`,
        413,
      );
    }

    const existing = await this.listArtifacts(workspace);
    if (existing.length >= this.limits.maxArtifactsPerTenant) {
      throw new ArtifactError(
        "artifact_limit_reached",
        `Tenant artifact limit reached (${this.limits.maxArtifactsPerTenant}). Delete an old artifact before uploading.`,
        429,
      );
    }

    const maxStorage = params.maxStorageBytesOverride ?? this.limits.maxTenantStorageBytes;
    const usedBytes = await computeDirectorySizeBytes(workspace.artifactsDir);
    if (usedBytes + params.data.length > maxStorage) {
      throw new ArtifactError(
        "storage_quota_exceeded",
        `Upload would exceed tenant storage quota (${maxStorage} bytes)`,
        413,
      );
    }

    const safeName = sanitizeFilename(params.filename);
    const id = randomUUID();
    const artifactDir = path.join(workspace.artifactsDir, id);
    await fsp.mkdir(artifactDir, { recursive: true, mode: 0o700 });

    const shouldExtract =
      params.extractZip !== false && isZipBuffer(safeName, params.data);

    try {
      let sizeBytes: number;
      let fileCount: number;
      let kind: "file" | "archive";
      let entryPath: string;

      if (shouldExtract) {
        const extracted = await extractZipSafely(params.data, artifactDir, {
          maxUncompressedZipBytes: Math.min(
            this.limits.maxUncompressedZipBytes,
            Math.max(0, maxStorage - usedBytes),
          ),
          maxZipEntries: this.limits.maxZipEntries,
        });
        if (extracted.fileCount === 0) {
          throw new ArtifactError(
            "empty_archive",
            "ZIP archive contained no extractable files",
            400,
          );
        }
        sizeBytes = extracted.totalBytes;
        fileCount = extracted.fileCount;
        kind = "archive";
        entryPath = `/artifacts/${id}`;
      } else {
        const filePath = path.join(artifactDir, safeName);
        await fsp.writeFile(filePath, params.data, { flag: "wx", mode: 0o600 });
        sizeBytes = params.data.length;
        fileCount = 1;
        kind = "file";
        entryPath = `/artifacts/${id}/${safeName}`;
      }

      const files = await listFilesRelative(artifactDir, 200);
      const metadata: ArtifactMetadata = {
        id,
        filename: safeName,
        kind,
        virtualPath: `/artifacts/${id}`,
        entryPath,
        sizeBytes,
        fileCount,
        createdAt: new Date().toISOString(),
        files,
      };

      await fsp.writeFile(
        path.join(artifactDir, META_FILENAME),
        JSON.stringify(metadata, null, 2),
        { mode: 0o600 },
      );

      return metadata;
    } catch (err) {
      await fsp.rm(artifactDir, { recursive: true, force: true });
      throw err;
    }
  }
}
