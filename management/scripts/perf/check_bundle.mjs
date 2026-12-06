import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const ROOT = process.cwd();
const NEXT_DIR = path.join(ROOT, '.next');
const BUILD_MANIFEST_PATH = path.join(NEXT_DIR, 'build-manifest.json');
const APP_MANIFEST_PATH = path.join(NEXT_DIR, 'app-build-manifest.json');
const BUDGET_BYTES = Number.parseInt(
  process.env.PERF_MAIN_ROUTE_GZIP_BUDGET_BYTES ?? String(180 * 1024),
  10,
);

function fail(message) {
  console.error(`[bundle-check] ${message}`);
  process.exit(1);
}

function readJSON(filePath) {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (error) {
    fail(`failed to parse ${filePath}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

if (!fs.existsSync(NEXT_DIR)) {
  fail('missing .next directory. Run `npm run build` first.');
}

const buildManifest = readJSON(BUILD_MANIFEST_PATH);
const appManifest = readJSON(APP_MANIFEST_PATH);
if (!buildManifest || !appManifest) {
  fail('missing Next.js manifest files. Run `npm run build` first.');
}

const candidateFiles = new Set();

const appPages = appManifest.pages && typeof appManifest.pages === 'object'
  ? appManifest.pages
  : {};
const pageKeyCandidates = ['/page', '/index/page', '/'];
let pageKey = pageKeyCandidates.find((key) => Array.isArray(appPages[key]));
if (!pageKey) {
  pageKey = Object.keys(appPages).find((key) => key.endsWith('/page')) ?? null;
}

if (pageKey && Array.isArray(appPages[pageKey])) {
  for (const file of appPages[pageKey]) {
    if (typeof file === 'string') {
      candidateFiles.add(file);
    }
  }
} else {
  if (Array.isArray(buildManifest.rootMainFiles)) {
    for (const file of buildManifest.rootMainFiles) {
      if (typeof file === 'string') {
        candidateFiles.add(file);
      }
    }
  }

  if (buildManifest.pages && Array.isArray(buildManifest.pages['/_app'])) {
    for (const file of buildManifest.pages['/_app']) {
      if (typeof file === 'string') {
        candidateFiles.add(file);
      }
    }
  }
}

if (candidateFiles.size === 0) {
  fail('no candidate JS files found for main route budget check');
}

const jsFiles = Array.from(candidateFiles).filter((file) => file.endsWith('.js'));
if (jsFiles.length === 0) {
  fail('no JavaScript files resolved for main route budget check');
}

const sized = [];
let totalGzip = 0;

for (const file of jsFiles) {
  const absolute = path.join(NEXT_DIR, file);
  if (!fs.existsSync(absolute)) {
    continue;
  }
  const source = fs.readFileSync(absolute);
  const gzip = zlib.gzipSync(source, { level: zlib.constants.Z_BEST_COMPRESSION }).length;
  totalGzip += gzip;
  sized.push({ file, gzip });
}

if (sized.length === 0) {
  fail('resolved JS files were not found on disk after build');
}

sized.sort((left, right) => right.gzip - left.gzip);

console.log('[bundle-check] Main route gzip budget report');
for (const entry of sized) {
  console.log(`  - ${entry.file}: ${(entry.gzip / 1024).toFixed(2)} KB`);
}
console.log(`[bundle-check] Total: ${(totalGzip / 1024).toFixed(2)} KB / ${(BUDGET_BYTES / 1024).toFixed(2)} KB budget`);

if (totalGzip > BUDGET_BYTES) {
  fail(`first-load JS budget exceeded: ${totalGzip} > ${BUDGET_BYTES} bytes`);
}

console.log('[bundle-check] PASS');
