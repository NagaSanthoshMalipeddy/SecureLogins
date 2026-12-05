/**
 * Starts all three servers:  npm start
 */
import { pathToFileURL } from 'node:url';
import { LAB, APP_B, IDP } from './config.js';
import { createIdpApp } from './idp/server.js';
import { createLabApp } from './lab/server.js';
import { createAppB } from './app-b/server.js';

function listen(app, port, host) {
  return new Promise((resolve, reject) => {
    const server = app.listen(port, host, (err) => (err ? reject(err) : resolve(server)));
    server.once('error', reject);
  });
}

export async function startAll() {
  const servers = await Promise.all([
    listen(createIdpApp(), IDP.port, '127.0.0.1'),
    listen(createLabApp(), LAB.port, 'localhost'),
    listen(createAppB(), APP_B.port, 'localhost'),
  ]);

  return {
    close: () =>
      Promise.all(
        servers.map(
          (server) =>
            new Promise((resolve) => {
              server.closeAllConnections();
              server.close(resolve);
            })
        )
      ),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  await startAll();
  console.log(`
  Login Lab is running

    Login Lab (main app)   ${LAB.origin}
    App B (SSO demo)       ${APP_B.origin}
    MockID (identity prov) ${IDP.issuer}

  Demo accounts:  alice / password123  (both in Login Lab and in MockID)
`);
}
