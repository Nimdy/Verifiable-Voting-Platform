import { startTrusteeHttp } from './trustee-http.ts';

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`missing ${name}`);
  return value;
}

const handle = await startTrusteeHttp(arg('--dir'), Number(arg('--port')));
process.stdout.write(`vvp-trustee-listening ${handle.port}\n`);
process.on('SIGTERM', () => {
  void handle.close().then(() => process.exit(0));
});
