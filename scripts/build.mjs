import { cpSync, mkdirSync, rmSync } from 'node:fs';

const output = new URL('../dist/', import.meta.url);
rmSync(output, { recursive: true, force: true });
mkdirSync(output, { recursive: true });
for (const file of ['index.html', 'styles.css', 'script.js', 'logo.svg', 'accounts.html', 'accounts.css', 'accounts.js']) {
  cpSync(new URL(`../${file}`, import.meta.url), new URL(`./${file}`, output));
}
mkdirSync(new URL('./public/', output), { recursive: true });
cpSync(new URL('../public/manus-routes.json', import.meta.url), new URL('./manus-routes.json', output));
