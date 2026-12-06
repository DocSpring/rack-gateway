// /llms-full.txt: every page's Markdown copy in one file, in the sidebar's order.
import type { APIRoute } from "astro";
import { orderedDocs, pageMarkdown, SUMMARY } from "../lib/markdown-pages";

export const GET: APIRoute = async (context) => {
  const docs = await orderedDocs();
  const pages = await Promise.all(docs.map((entry) => pageMarkdown(entry, context.locals)));
  const text = [`# Rack Gateway documentation\n\n> ${SUMMARY}\n`, ...pages].join("\n---\n\n");
  return new Response(text, { headers: { "Content-Type": "text/plain; charset=utf-8" } });
};
