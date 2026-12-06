// Cross-platform Google Home Sign-in - Objective-C static metadata reflection catalog
// Clean-room Node.js implementation matching the NativeMetadata.m JSON contract.

import fs from 'node:fs';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const CATALOG_SHA256 = 'cf175bb8bb11888791b587e1cbd29d4ecfc6c13a255c1eb443a2488fe9467d66';
const MAX_COMPRESSED_BYTES = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024;
const MAX_QUERY_BYTES = 4096;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

export class MetadataError extends Error {
  constructor(message) {
    super(message);
    this.name = 'MetadataError';
  }
}

/**
 * Load and integrity-verify the gzipped Objective-C class/method/image snapshot.
 */
export function loadObjCCatalog(catalogPath = new URL('../data/objc-catalog.json.gz', import.meta.url), expectedSha256 = CATALOG_SHA256) {
  const stat = fs.statSync(catalogPath);
  if (stat.size > MAX_COMPRESSED_BYTES) {
    throw new MetadataError('Objective-C metadata catalog exceeds size limit');
  }
  const compressed = fs.readFileSync(catalogPath);
  if (expectedSha256 !== null) {
    const digest = crypto.createHash('sha256').update(compressed).digest('hex');
    if (digest !== expectedSha256) {
      throw new MetadataError('Objective-C metadata catalog integrity check failed');
    }
  }
  const parsed = JSON.parse(zlib.gunzipSync(compressed, { maxOutputLength: MAX_DECOMPRESSED_BYTES }).toString('utf8'));
  if (!Array.isArray(parsed?.images) || !Array.isArray(parsed?.classes)) {
    throw new MetadataError('Invalid Objective-C metadata catalog format');
  }
  for (const img of parsed.images) {
    if (typeof img !== 'string' || (!img.startsWith('/System/') && !img.startsWith('/usr/lib/'))) {
      throw new MetadataError('Metadata catalog image outside system boundary');
    }
  }
  return parsed;
}

/**
 * Read-only Objective-C metadata query engine matching NativeMetadata.m:
 * - { op: "tables" } -> { classes: string[], images: string[] }
 * - { op: "class", name: string } -> { text, superclass, image, methods: [[sel, enc, img], ...] } | null
 * - { op: "imageClasses", name: string } -> string[] | null
 */
export class StaticRuntimeMetadata {
  constructor(catalog) {
    if (!Array.isArray(catalog?.images) || !Array.isArray(catalog?.classes)) {
      throw new MetadataError('Invalid catalog object');
    }
    this.images = [...catalog.images];
    this.names = [];
    this.classMap = new Map();
    this.imageClassesMap = new Map(this.images.map((img) => [img, []]));

    for (const entry of catalog.classes) {
      if (!Array.isArray(entry) || entry.length < 4) {
        continue;
      }
      const [name, superclass, imageIdx, rawMethods] = entry;
      const imagePath = Number.isInteger(imageIdx) && imageIdx >= 0 && imageIdx < this.images.length
        ? this.images[imageIdx]
        : null;
      this.names.push(name);
      if (imagePath !== null) {
        this.imageClassesMap.get(imagePath).push(name);
      }
      const methods = Array.isArray(rawMethods)
        ? rawMethods.map((m) => {
            // Full catalogs carry the implementing image per method; it can differ
            // from the declaring class's image. Short rows fall back to the class.
            if (m.length >= 3) {
              const at = Number.isInteger(m[2]) && m[2] >= 0 && m[2] < this.images.length ? this.images[m[2]] : null;
              return [m[0], m[1] ?? null, at];
            }
            return [m[0], m[1] ?? null, imagePath];
          })
        : [];
      this.classMap.set(name, {
        text: name,
        superclass: typeof superclass === 'string' ? superclass : null,
        image: imagePath,
        methods,
      });
    }
    this.tablesJson = JSON.stringify({ classes: this.names, images: this.images });
  }

  query(rawRequest) {
    if (typeof rawRequest !== 'string' || Buffer.byteLength(rawRequest, 'utf8') > MAX_QUERY_BYTES) {
      throw new MetadataError('Invalid runtime metadata query');
    }
    let req;
    try {
      req = JSON.parse(rawRequest);
    } catch {
      throw new MetadataError('Invalid runtime metadata query');
    }
    if (req === null || typeof req !== 'object' || Array.isArray(req)) {
      throw new MetadataError('Invalid runtime metadata query');
    }

    let response;
    if (req.op === 'tables') {
      response = this.tablesJson;
    } else if (req.op === 'class') {
      if (typeof req.name !== 'string' || req.name.length === 0 || req.name.length > 512) {
        throw new MetadataError('Invalid runtime metadata query');
      }
      const rec = this.classMap.get(req.name) ?? null;
      response = JSON.stringify(rec);
    } else if (req.op === 'imageClasses') {
      if (typeof req.name !== 'string' || req.name.length === 0 || req.name.length > 1024) {
        throw new MetadataError('Invalid runtime metadata query');
      }
      const list = this.imageClassesMap.get(req.name) ?? null;
      response = JSON.stringify(list);
    } else {
      throw new MetadataError('Unsupported metadata operation');
    }

    if (Buffer.byteLength(response, 'utf8') > MAX_RESPONSE_BYTES) {
      throw new MetadataError('Metadata response limit exceeded');
    }
    return response;
  }
}
