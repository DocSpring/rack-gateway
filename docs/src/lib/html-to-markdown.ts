// Converts a rendered docs page to Markdown, for the `.md` copy of every page (src/pages/[...slug].md.ts) and
// llms-full.txt. Adapted from DocSpring's docs, which adapted starlight-llms-txt's entryToSimpleMarkdown.ts (MIT,
// https://github.com/delucis/starlight-llms-txt). Links become absolute, so a copied page works on its own.
import type { Element, ElementContent, Root, RootContent } from "hast";
import { matches, select, selectAll } from "hast-util-select";
import rehypeParse from "rehype-parse";
import rehypeRemark from "rehype-remark";
import remarkGfm from "remark-gfm";
import remarkStringify from "remark-stringify";
import { unified } from "unified";
import { remove } from "unist-util-remove";
import { mermaidClassName } from "../plugins/remark-mermaid.mjs";

const text = (value: string): ElementContent => ({ type: "text", value });
const element = (
  tagName: string,
  children: ElementContent[],
  properties: Element["properties"] = {},
): Element => ({ type: "element", tagName, properties, children });

// The text of an element and its children
const textOf = (node: RootContent | ElementContent): string => {
  if (node.type === "text") return node.value;
  if (node.type === "element") return node.children.map(textOf).join("");
  return "";
};

// Headings' "Section titled ..." anchor links and screen-reader-only labels
function removeChrome() {
  return (tree: Root) => {
    remove(tree, (node) => matches(".sl-anchor-link, .sr-only", node as RootContent));
  };
}

// A Mermaid diagram (a placeholder the browser draws: src/plugins/remark-mermaid.mjs) becomes its source again
function mermaidToCode() {
  return (tree: Root) => {
    for (const diagram of selectAll(`div.${mermaidClassName}`, tree)) {
      const source = diagram.properties.dataContent;
      if (typeof source !== "string") continue;
      diagram.tagName = "pre";
      diagram.properties = {};
      diagram.children = [element("code", [text(source)], { className: ["language-mermaid"] })];
    }
  };
}

// An aside becomes a quote that starts with its title: "> **Note:** ..."
function asidesToQuotes() {
  return (tree: Root) => {
    for (const aside of selectAll(".starlight-aside", tree)) {
      const title = select(".starlight-aside__title", aside);
      const content = select(".starlight-aside__content", aside);
      const children = content ? content.children : [];
      const first = children.find(
        (child): child is Element => child.type === "element" && child.tagName === "p",
      );
      const label = element("strong", [text(`${title ? textOf(title).trim() : "Note"}:`)]);
      if (first) {
        first.children.unshift(label, text(" "));
      } else {
        children.unshift(element("p", [label]));
      }
      aside.tagName = "blockquote";
      aside.properties = {};
      aside.children = children;
    }
  };
}

// A link card becomes "[Title](url): description"
function linkCardsToLinks() {
  return (tree: Root) => {
    for (const card of selectAll(".sl-link-card", tree)) {
      const link = select("a", card);
      if (!link) continue;
      const title = textOf(select(".title", card) ?? link).trim();
      const description = select(".description", card);
      card.tagName = "p";
      card.properties = {};
      card.children = [
        element("a", [text(title)], { href: link.properties.href }),
        ...(description ? [text(`: ${textOf(description).trim()}`)] : []),
      ];
    }
  };
}

// A card's title becomes bold text
function cardTitles() {
  return (tree: Root) => {
    for (const title of selectAll(".card > .title", tree)) {
      title.properties = {};
      title.children = [element("strong", [text(textOf(title).trim())])];
    }
  };
}

// Code blocks keep their language, and a file name above the code stays code
function codeBlockLanguages() {
  return (tree: Root) => {
    for (const block of selectAll(".expressive-code", tree)) {
      const title = select("figcaption .title", block);
      if (title && textOf(title).trim()) {
        title.tagName = "p";
        title.properties = {};
        title.children = [element("code", [text(textOf(title).trim())])];
      }
      const pre = select("pre", block);
      const code = select("pre code", block);
      if (!(pre?.properties.dataLanguage && code)) continue;
      const className = Array.isArray(code.properties.className) ? code.properties.className : [];
      code.properties.className = [...className, `language-${pre.properties.dataLanguage}`];
    }
  };
}

// Tabs become a list: each tab's label, then its panel
function tabsToLists() {
  return (tree: Root) => {
    for (const tabs of selectAll("starlight-tabs", tree)) {
      const labels = selectAll('[role="tab"]', tabs);
      const panels = selectAll('[role="tabpanel"]', tabs);
      tabs.tagName = "ul";
      tabs.properties = {};
      tabs.children = labels.flatMap((label, index) => {
        const panel = panels[index];
        if (!panel) return [];
        return [element("li", [element("p", [text(textOf(label).trim())]), panel])];
      });
    }
  };
}

// Links and images become absolute URLs. The pages link from the domain's root ("/getting-started/"), and the site
// lives under a path, so a root-relative link resolves against the site's base.
function absoluteLinks(pageUrl: string, siteBase: string) {
  const basePath = new URL(siteBase).pathname;
  return (tree: Root) => {
    for (const node of selectAll("a[href], img[src]", tree)) {
      const attribute = node.tagName === "a" ? "href" : "src";
      const value = node.properties[attribute];
      if (typeof value !== "string") continue;
      const rooted =
        value.startsWith("/") && !value.startsWith("//") && !value.startsWith(basePath);
      node.properties[attribute] = rooted
        ? new URL(value.slice(1), siteBase).toString()
        : new URL(value, pageUrl).toString();
    }
  };
}

// remark-stringify escapes "&" before a letter in link URLs ("?a=1\&b=2"), in case it starts a character reference.
// An agent that copies a link from the raw text would keep the backslash. A query parameter can't form a reference
// without a ";".
function unescapeLinkAmpersands(markdown: string): string {
  return markdown.replace(
    /\]\(([^()\s]*)\)/g,
    (_link, url: string) => `](${url.replaceAll("\\&", "&")})`,
  );
}

export async function htmlToMarkdown(
  html: string,
  pageUrl: string,
  siteBase: string,
): Promise<string> {
  const file = await unified()
    .use(rehypeParse, { fragment: true })
    .use(removeChrome)
    .use(mermaidToCode)
    .use(asidesToQuotes)
    .use(linkCardsToLinks)
    .use(cardTitles)
    .use(codeBlockLanguages)
    .use(tabsToLists)
    .use(absoluteLinks, pageUrl, siteBase)
    .use(rehypeRemark)
    .use(remarkGfm)
    .use(remarkStringify)
    .process(html);
  return unescapeLinkAmpersands(String(file).trim());
}
