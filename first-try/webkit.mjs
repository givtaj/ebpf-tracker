// The README's example in WebKit, the engine of Safari:  node webkit.mjs ADDRESS PICTURES
import { webkit } from "playwright";
const [address, pictures] = process.argv.slice(2);
const browser = await webkit.launch();
console.log("WebKit", browser.version());
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
page.on("pageerror", error => console.log("PAGE ERROR:", error.message));
page.on("console", message => message.type() === "error" && console.log("CONSOLE ERROR:", message.text()));
let failed = 0;
const see = async words => {
  const there = await page.getByText(words).first().waitFor({ state: "visible", timeout: 10000 }).then(() => true, () => false);
  failed += !there;
  console.log(there ? "seen:" : "NOT SEEN:", words);
};
await page.goto(address, { waitUntil: "domcontentloaded" });
await page.waitForTimeout(8000);
await page.screenshot({ path: `${pictures}/webkit-1.png` });
console.log("words on the page:", (await page.evaluate(() => document.body.innerText)).split(/\s+/).length);
for (const [click, words] of [["Inspect failed file opens", ["/data/fixture-missing-input.txt", "ENOENT"]], ["Compare with control", ["/data/file-open-control.txt"]]]) {
  await page.getByText(click).first().click({ timeout: 10000 }).then(() => console.log("clicked:", click), error => { failed += 1; console.log("NOT CLICKED:", click, error.message.split("\n")[0]); });
  for (const one of words) await see(one);
}
await page.screenshot({ path: `${pictures}/webkit-2.png` });
await browser.close();
console.log(failed ? "RESULT: something the README promises was not there" : "RESULT: the page showed what the README promises");
process.exit(failed ? 1 : 0);
