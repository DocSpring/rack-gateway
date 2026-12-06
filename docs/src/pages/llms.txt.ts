// /llms.txt (https://llmstxt.org): what Rack Gateway is, and a link to the Markdown copy of every page, in the
// sidebar's sections and order.
import type { APIRoute } from "astro";
import {
  type DocsEntry,
  markdownUrl,
  orderedDocs,
  SITE_BASE,
  SUMMARY,
  sectionSlugs,
  sidebarSections,
} from "../lib/markdown-pages";

const line = (entry: DocsEntry) =>
  `- [${entry.data.title}](${markdownUrl(entry.id)})${entry.data.description ? `: ${entry.data.description}` : ""}`;

export const GET: APIRoute = async () => {
  const docs = await orderedDocs();
  const byId = new Map(docs.map((entry) => [entry.id, entry]));
  const listed = new Set<string>();
  const take = (id: string): string[] => {
    const entry = byId.get(id);
    if (!entry || listed.has(id)) return [];
    listed.add(id);
    return [line(entry)];
  };

  const lines = [
    "# Rack Gateway",
    "",
    `> ${SUMMARY}`,
    "",
    "Every page below is plain Markdown. A page's HTML is at the same address with a trailing slash instead of `.md`.",
    "",
    ...take("index"),
    "",
  ];
  for (const section of sidebarSections) {
    lines.push(`## ${section.label}`, "", ...sectionSlugs(section).flatMap(take), "");
  }
  const rest = docs.filter((entry) => !listed.has(entry.id));
  if (rest.length > 0) {
    lines.push("## Other pages", "", ...rest.flatMap((entry) => take(entry.id)), "");
  }
  lines.push(
    "## Optional",
    "",
    `- [All docs in one file](${new URL("llms-full.txt", SITE_BASE)})`,
    "- [Source code](https://github.com/DocSpring/rack-gateway)",
    "",
  );
  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
