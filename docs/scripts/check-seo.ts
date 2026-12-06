/**
 * Checks the built site (dist) for what search engines and shared links need: every page has a unique title, a
 * description, its canonical URL, a 1200×630 social card that exists, valid JSON-LD, and a place in the sitemap.
 * Run after the build (`bun run build`). There's no robots.txt to check: crawlers read it only at the host's root,
 * and the site lives under a path on GitHub Pages. Each page links the sitemap instead (<link rel="sitemap">).
 */

import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join, relative } from "node:path";

const DIST_DIR = "./dist";
const SITE = "https://docspring.github.io/rack-gateway/";

const problems: string[] = [];
const problem = (where: string, message: string) => problems.push(`${where}: ${message}`);

async function walk(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = await Promise.all(
    entries.map((entry) => {
      const path = join(dir, entry.name);
      return entry.isDirectory() ? walk(path) : Promise.resolve([path]);
    }),
  );
  return files.flat();
}

const attr = (html: string, pattern: RegExp) => html.match(pattern)?.[1];
const meta = (html: string, key: string) =>
  attr(html, new RegExp(`<meta (?:name|property)="${key}" content="([^"]*)"`));

/** The dist file a site URL points at, or null if it's off-site. */
function distFile(url: string): string | null {
  if (!url.startsWith(SITE)) return null;
  const path = url.slice(SITE.length);
  return join(DIST_DIR, path === "" || path.endsWith("/") ? `${path}index.html` : path);
}

/** A PNG's width and height, or null if the bytes aren't a PNG. */
function pngSize(bytes: Buffer): [number, number] | null {
  if (bytes.subarray(0, 8).toString("hex") !== "89504e470d0a1a0a") return null;
  return [bytes.readUInt32BE(16), bytes.readUInt32BE(20)];
}

async function checkImage(name: string, image: string | undefined) {
  const file = image ? distFile(image) : null;
  if (!file) {
    problem(name, `og:image ${image} isn't on this site`);
  } else if (!existsSync(file)) {
    problem(name, `og:image ${image} doesn't exist (public/og.png)`);
  } else {
    const size = pngSize(await readFile(file));
    if (!size || size[0] !== 1200 || size[1] !== 630) {
      problem(name, `og:image ${image} isn't a 1200×630 PNG`);
    }
  }
}

function checkJsonLd(name: string, html: string) {
  for (const [, json] of html.matchAll(/<script type="application\/ld\+json">([^<]*)<\/script>/g)) {
    try {
      const data = JSON.parse(json);
      if (data["@context"] !== "https://schema.org" || !data["@type"]) {
        problem(name, "JSON-LD without @context https://schema.org and @type");
      }
    } catch (error) {
      problem(name, `JSON-LD doesn't parse: ${(error as Error).message}`);
    }
  }
}

const files = await walk(DIST_DIR);
const pages = files.filter((file) => file.endsWith(".html") && !file.endsWith("404.html"));
if (pages.length === 0) {
  problem(DIST_DIR, "no pages: build the site first");
}

const titles = new Map<string, string>();
const canonicals = new Set<string>();

for (const file of pages) {
  const name = relative(DIST_DIR, file);
  const html = await readFile(file, "utf8");
  if (/<meta name="robots" content="[^"]*noindex/.test(html)) continue;

  const title = attr(html, /<title>([^<]*)<\/title>/);
  if (!title) {
    problem(name, "no <title>");
  } else if (titles.has(title)) {
    problem(name, `title "${title}" is also used by ${titles.get(title)}`);
  } else {
    titles.set(title, name);
  }

  const description = meta(html, "description");
  if (!description) {
    problem(name, "no meta description");
  } else if (description.length > 200) {
    problem(name, `description is ${description.length} characters; keep it under 200`);
  }

  const expected = `${SITE}${name.replace(/index\.html$/, "")}`;
  const canonical = attr(html, /<link rel="canonical" href="([^"]*)"/);
  if (canonical !== expected) {
    problem(name, `canonical is ${canonical}, expected ${expected}`);
  }
  canonicals.add(expected);

  for (const key of ["og:title", "og:description", "og:url", "twitter:card"]) {
    if (!meta(html, key)) problem(name, `no ${key}`);
  }
  await checkImage(name, meta(html, "og:image"));
  checkJsonLd(name, html);
}

if (existsSync(join(DIST_DIR, "sitemap-index.xml"))) {
  const listed = new Set<string>();
  for (const file of files.filter((f) => /sitemap-\d+\.xml$/.test(f))) {
    for (const [, loc] of (await readFile(file, "utf8")).matchAll(/<loc>([^<]*)<\/loc>/g)) {
      listed.add(loc);
    }
  }
  for (const url of canonicals) {
    if (!listed.has(url)) problem("sitemap", `${url} is missing from the sitemap`);
  }
} else {
  problem("sitemap-index.xml", "missing");
}

if (problems.length > 0) {
  console.error(`check-seo found ${problems.length} problem(s):\n${problems.join("\n")}`);
  process.exitCode = 1;
} else {
  console.log(
    `check-seo: ${pages.length} pages, each with its title, description, card and canonical URL`,
  );
}
