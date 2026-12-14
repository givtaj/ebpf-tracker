// Node 22 resolves a directory argument to this file instead of discovering tests.
for (const name of require("node:fs").readdirSync(__dirname).sort()) {
  if (name.endsWith(".test.cjs")) require("./" + name);
}
