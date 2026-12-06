// @ts-check

import { unified } from "@astrojs/markdown-remark";
import starlight from "@astrojs/starlight";
import { defineConfig } from "astro/config";
import starlightImageZoom from "starlight-image-zoom";
import starlightLinksValidator from "starlight-links-validator";
import remarkMermaid from "./src/plugins/remark-mermaid.mjs";
import { sidebar } from "./src/sidebar.mjs";

// https://astro.build/config
export default defineConfig({
  site: "https://docspring.github.io/rack-gateway",
  markdown: {
    processor: unified({ remarkPlugins: [remarkMermaid] }),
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
