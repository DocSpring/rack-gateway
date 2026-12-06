// @ts-check

import { unified } from "@astrojs/markdown-remark";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import starlightImageZoom from "starlight-image-zoom";
import starlightLinksValidator from "starlight-links-validator";
import remarkBaseLinks from "./src/plugins/remark-base-links.mjs";
import remarkMermaid from "./src/plugins/remark-mermaid.mjs";
import { sidebar } from "./src/sidebar.mjs";

// The site lives under a path on GitHub Pages. Astro prefixes its own URLs with it (assets, the sidebar, canonical
// URLs, the sitemap), and remark-base-links the root-relative links the pages are written with.
const site = "https://docspring.github.io";
const base = "/rack-gateway";
// Every page's card when it's shared (1200×630, public/og.png)
const socialImage = `${site}${base}/og.png`;

// https://astro.build/config
export default defineConfig({
  site,
  base,
  markdown: {
    processor: unified({ remarkPlugins: [remarkMermaid, [remarkBaseLinks, { base }]] }),
  },
  integrations: [
    starlight({
      title: "Rack Gateway",
      description: "SOC 2 compliant authentication gateway for Convox racks",
      logo: {
        src: "./src/assets/logo.svg",
        replacesTitle: true,
      },
      favicon: "/favicon.svg",
      head: [
        { tag: "meta", attrs: { property: "og:image", content: socialImage } },
        { tag: "meta", attrs: { property: "og:image:width", content: "1200" } },
        { tag: "meta", attrs: { property: "og:image:height", content: "630" } },
        { tag: "meta", attrs: { name: "twitter:image", content: socialImage } },
      ],
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/docspring/rack-gateway",
        },
      ],
      editLink: {
        baseUrl: "https://github.com/docspring/rack-gateway/edit/main/docs/",
      },
      plugins: [starlightImageZoom(), starlightLinksValidator()],
      components: {
        MarkdownContent: "./src/components/overrides/MarkdownContent.astro",
      },
      customCss: ["./src/styles/global.css"],
      sidebar,
    }),
  ],
});
