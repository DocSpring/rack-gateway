// Puts the site's base path (astro.config.mjs's `base`) in front of the root-relative links and images the pages are
// written with, so "/getting-started/" becomes "/rack-gateway/getting-started/". The pages stay free of the base,
// and starlight-links-validator, which reads the rendered links, sees the paths the site really serves.

const ATTRIBUTES = new Set(["href", "src"]);

export default function remarkBaseLinks({ base }) {
  const prefix = base.replace(/\/+$/, "");
  // href="/x" or src="/x" in raw HTML, unless it's protocol-relative or already has the base
  const htmlLink = new RegExp(`\\b(href|src)="\\/(?!\\/|${prefix.slice(1)}\\/)`, "g");
  const withBase = (url) =>
    typeof url === "string" &&
    url.startsWith("/") &&
    !url.startsWith("//") &&
    !url.startsWith(`${prefix}/`)
      ? `${prefix}${url}`
      : url;

  const visit = (node) => {
    if (node.type === "link" || node.type === "image" || node.type === "definition") {
      node.url = withBase(node.url);
    } else if (node.type === "mdxJsxFlowElement" || node.type === "mdxJsxTextElement") {
      for (const attribute of node.attributes ?? []) {
        if (attribute.type === "mdxJsxAttribute" && ATTRIBUTES.has(attribute.name)) {
          attribute.value = withBase(attribute.value);
        }
      }
    } else if (node.type === "html") {
      node.value = node.value.replace(htmlLink, (_match, name) => `${name}="${prefix}/`);
    }
    for (const child of node.children ?? []) {
      visit(child);
    }
  };
  return visit;
}
