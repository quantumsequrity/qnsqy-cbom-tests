import path from 'path';
import { test, expect } from '../../../playwright';
import { buildCommonLocators, createCollection, createRequest } from '../../../pages';
import { waitForReadyPage } from '../../../utils';
import { note, startServers, stopServers } from './servers';

for (const check of ['on', 'off']) {
  test(`servers with limits, certificate check ${check}`, async ({ launchElectronApp, createTmpDir }) => {
    test.setTimeout(300_000);
    const servers = await startServers();
    try {
      const app = await launchElectronApp({
        initUserDataPath: path.join(__dirname, 'init-user-data'),
        templateVars: { sslVerification: String(check === 'on'), caFile: process.env.CA_FILE! }
      });
      const versions = await app.evaluate(() => process.versions);
      const page = await waitForReadyPage(app);
      const { response } = buildCommonLocators(page);
      await createCollection(page, 'trial', await createTmpDir('trial'));
      for (const { name, port } of servers) {
        await createRequest(page, name, 'trial', { url: `https://127.0.0.1:${port}/` });
        await page.getByTestId('send-arrow-icon').click();
        await page.waitForTimeout(4000);
        await expect(response.cancelRequestButton()).toHaveCount(0, { timeout: 30_000 });
        const pane = (await response.pane().innerText()).replace(/\s*\n\s*/g, ' ');
        note({ app: process.env.APP_NAME, electron: versions.electron, check, server: name, pane });
        if (name === 'ML-DSA-65') await response.pane().screenshot({ path: path.join(process.env.PICTURES!, `changed-${check}.png`) });
      }
    } finally {
      await stopServers(servers);
    }
  });
}
