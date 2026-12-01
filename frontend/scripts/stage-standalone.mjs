import { cpSync, existsSync } from "node:fs";

// Next's standalone server serves these directories, but omits them from its output.
cpSync(".next/static", ".next/standalone/.next/static", { recursive: true });
if (existsSync("public")) {
  cpSync("public", ".next/standalone/public", { recursive: true });
}
