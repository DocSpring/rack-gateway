// Every docs page as Markdown, next to its HTML page: /getting-started/ is also /getting-started.md (and the home page
// is /index.md), for AI assistants. /llms.txt lists them all.

import { getCollection } from "astro:content";
import type { APIRoute, GetStaticPaths } from "astro";
import { type DocsEntry, pageMarkdown } from "../lib/markdown-pages";

export const getStaticPaths = (async () => {
  const entries = await getCollection("docs");
  return entries.map((entry) => ({ params: { slug: entry.id }, props: { entry } }));
}) satisfies GetStaticPaths;

export const GET: APIRoute = async (context) => {
  const { entry } = context.props as { entry: DocsEntry };
  return new Response(await pageMarkdown(entry, context.locals), {
    headers: { "Content-Type": "text/markdown; charset=utf-8" },
  });
};
