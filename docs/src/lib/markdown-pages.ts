// The Markdown copy of each docs page, shared by /<page>.md, /llms.txt and /llms-full.txt. Each page is rendered, then
// converted (src/lib/html-to-markdown.ts), so the Starlight components come out as they do on the page.

import { type CollectionEntry, getCollection, render } from "astro:content";
import mdxServer from "@astrojs/mdx/server.js";
import { experimental_AstroContainer } from "astro/container";
import { sidebar } from "../sidebar.mjs";
import { htmlToMarkdown } from "./html-to-markdown";

export type DocsEntry = CollectionEntry<"docs">;

// The site's root URL, with its trailing slash: astro.config.mjs's `site` and `base`
export const SITE_BASE = new URL(
  import.meta.env.BASE_URL.replace(/\/?$/, "/"),
  import.meta.env.SITE,
).toString();

export const pageUrl = (id: string): string =>
  new URL(id === "index" ? "" : `${id}/`, SITE_BASE).toString();

export const markdownUrl = (id: string): string => new URL(`${id}.md`, SITE_BASE).toString();

type SidebarItem = { slug?: string; items?: SidebarItem[] } | string;

// Every page's ID in sidebar order
function sidebarSlugs(items: readonly SidebarItem[]): string[] {
  return items.flatMap((item) => {
    if (typeof item === "string") return [item];
    return [...(item.slug ? [item.slug] : []), ...sidebarSlugs(item.items ?? [])];
  });
}

export const sidebarSections = (sidebar ?? []) as { label: string; items: SidebarItem[] }[];

export const sectionSlugs = (section: { items: SidebarItem[] }): string[] =>
  sidebarSlugs(section.items);

// Every docs page: the home page, then the sidebar's order, then any page the sidebar doesn't list
export async function orderedDocs(): Promise<DocsEntry[]> {
  const docs = await getCollection("docs");
  const order = ["index", ...sidebarSlugs(sidebarSections)];
  const rank = (id: string) => {
    const index = order.indexOf(id);
    return index === -1 ? order.length : index;
  };
  return docs.sort((a, b) => rank(a.id) - rank(b.id) || a.id.localeCompare(b.id));
}

const container = await experimental_AstroContainer.create({
  renderers: [{ name: "astro:jsx", ssr: mdxServer }],
});

export const SUMMARY =
  "Rack Gateway is an open-source authentication and authorization gateway for self-hosted Convox racks: Google " +
  "Workspace sign-in, role-based access control, MFA, deploy approvals and a tamper-evident audit log, in front of " +
  "each rack's API, with a CLI that wraps the Convox CLI.";

// A page as Markdown: its title, description and URL, then its content. `locals` are the endpoint's: Starlight's
// components (Aside) read its translations (locals.t) from them.
export async function pageMarkdown(entry: DocsEntry, locals: App.Locals): Promise<string> {
  const { Content } = await render(entry);
  const html = await container.renderToString(Content, { locals });
  const url = pageUrl(entry.id);
  const body = await htmlToMarkdown(html, url);
  const header = [`# ${entry.data.title}`];
  if (entry.data.description) {
    header.push(`> ${entry.data.description}`);
  }
  header.push(
    `Source: ${url}\nAll of Rack Gateway's documentation: ${new URL("llms.txt", SITE_BASE)}`,
  );
  return `${header.join("\n\n")}\n\n${body}\n`;
}
