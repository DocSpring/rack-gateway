#!/usr/bin/env node
/**
 * Checks the built site's copies for AI assistants (src/pages/[...slug].md.ts, llms.txt, llms-full.txt):
 * - every HTML page has a Markdown copy next to it (/x/ and /x.md), which names the page it copies;
 * - llms.txt links every page's copy exactly once, and nothing that doesn't exist;
 * - llms-full.txt holds every page;
 * - every link on the site in a copy points at a page or file that exists.
 * Run after the build (`bun run build`).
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

/** The dist file a site URL points at (a page's index.html, or the file itself), or undefined if it's off-site. */
function distFile(url: string): string | undefined {
  if (!url.startsWith(SITE)) return;
  const path = decodeURIComponent(new URL(url).pathname.slice(new URL(SITE).pathname.length));
  if (path === "" || path.endsWith("/")) return join(DIST_DIR, path, "index.html");
  return join(DIST_DIR, path);
}

const files = await walk(DIST_DIR);
const pages = files
  .map((file) => relative(DIST_DIR, file))
  .filter((file) => file.endsWith("index.html") && file !== "404.html");
if (pages.length === 0) {
  problem(DIST_DIR, "no pages: build the site first");
}

// Each page's ID: "index" for the home page, otherwise its path ("getting-started/quick-start")
const ids = pages.map((page) =>
  page === "index.html" ? "index" : page.replace(/\/index\.html$/, ""),
);

const llms = await readFile(join(DIST_DIR, "llms.txt"), "utf8").catch(() => "");
const full = await readFile(join(DIST_DIR, "llms-full.txt"), "utf8").catch(() => "");
if (!llms) problem("llms.txt", "missing");
if (!full) problem("llms-full.txt", "missing");

const llmsLinks = [...llms.matchAll(/\]\(([^)\s]+)\)/g)].map((match) => match[1]);
for (const link of llmsLinks) {
  const file = distFile(link);
  if (file && !existsSync(file)) {
    problem("llms.txt", `links ${link}, which doesn't exist`);
  }
}

for (const id of ids) {
  const pageUrl = id === "index" ? SITE : `${SITE}${id}/`;
  const copyUrl = `${SITE}${id}.md`;
  const copyFile = join(DIST_DIR, `${id}.md`);
  if (!existsSync(copyFile)) {
    problem(`${id}.md`, `missing: every page needs a Markdown copy (${pageUrl})`);
    continue;
  }
  const copy = await readFile(copyFile, "utf8");
  if (!(copy.startsWith("# ") && copy.includes(`Source: ${pageUrl}\n`))) {
    problem(`${id}.md`, `doesn't start with the page's title and "Source: ${pageUrl}"`);
  }
  const listed = llmsLinks.filter((link) => link === copyUrl).length;
  if (listed !== 1) {
    problem("llms.txt", `links ${copyUrl} ${listed} times, not once`);
  }
  if (!full.includes(`Source: ${pageUrl}\n`)) {
    problem("llms-full.txt", `doesn't hold ${pageUrl}`);
  }
  for (const [, url] of copy.matchAll(/\]\(([^)\s]+)\)/g)) {
    const file = distFile(url.replace(/#.*$/, ""));
    if (file && !existsSync(file)) {
      problem(`${id}.md`, `links ${url}, which doesn't exist`);
    }
  }
}

if (problems.length > 0) {
  console.error(`check-llms found ${problems.length} problem(s):\n${problems.join("\n")}`);
  process.exit(1);
}
console.log(
  `check-llms: ${ids.length} pages, each with its Markdown copy in llms.txt and llms-full.txt`,
);
