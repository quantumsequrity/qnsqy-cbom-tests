import fs from 'fs';
import path from 'path';
import { _electron, test } from '@playwright/test';
import { buildCommonLocators, createCollection, createRequest, openRequest } from '../utils/page';
import { closeElectronApp, waitForReadyPage } from '../../playwright';
import { note, send, startServers, stopServers } from './servers';

const launch = () =>
  _electron.launch({
    executablePath: process.env.BRUNO_APP!,
    args: ['--disable-gpu'],
    env: { ...process.env, PLAYWRIGHT: 'true', DISABLE_SINGLE_INSTANCE: 'true', DISABLE_SAMPLE_COLLECTION_IMPORT: 'true' } as Record<string, string>
  });

for (const check of ['on', 'off']) {
  test(`released app, certificate check ${check}`, async () => {
    test.setTimeout(300_000);
    const servers = await startServers();
    // The first start only tells where the app keeps its settings.
    let app = await launch();
    const about = await app.evaluate(({ app: a }) => ({ userData: a.getPath('userData'), version: a.getVersion(), packaged: a.isPackaged, versions: process.versions }));
    console.log(JSON.stringify(about));
    await waitForReadyPage(app).catch(() => {});
    await closeElectronApp(app);
    fs.writeFileSync(path.join(about.userData, 'preferences.json'), JSON.stringify({
      maximized: false,
      preferences: {
        onboarding: { hasLaunchedBefore: true, hasSeenWelcomeModal: true, lastSeenVersion: `v${about.version}` },
        ai: { enabled: false },
        request: {
          sslVerification: check === 'on',
          customCaCertificate: { enabled: true, filePath: process.env.CA_FILE },
          keepDefaultCaCertificates: { enabled: true }
        }
      }
    }, null, 2));
    app = await launch();
    try {
      const page = await waitForReadyPage(app);
      await page.setViewportSize({ width: 1280, height: 800 }).catch(() => {});
      const { response } = buildCommonLocators(page);
      const folder = path.join(process.env.PICTURES!, '..', `collection-${check}`);
      fs.mkdirSync(folder, { recursive: true });
      await createCollection(page, `trial-${check}`, folder);
      for (const { name, port, count } of servers) {
        await createRequest(page, name, `trial-${check}`, { url: `https://127.0.0.1:${port}/` });
        const pane = await send(page, response.pane(), port, () => openRequest(page, `trial-${check}`, name, { persist: true }));
        note({ app: `released ${about.version}`, electron: about.versions.electron, check, server: name, ...count, pane });
        if (name === 'ML-DSA-65') await response.pane().screenshot({ path: path.join(process.env.PICTURES!, `released-${check}.png`) });
      }
    } finally {
      await closeElectronApp(app);
      await stopServers(servers);
    }
  });
}
