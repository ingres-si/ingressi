/**
 * Fleet management on the master/slave pair of the test stack
 * (web-master:3002, web-slave:3003): the page, creating and deleting an
 * environment, and drift detection against a slave running this release
 * (the status reply of GET /api/instances/sync?status=1).
 */
import { test, expect, type BrowserContext } from '@playwright/test';
import { loginContext } from '../helpers/e2e-login';

const MASTER = 'http://localhost:3002';
const TOKEN = 'e2e-sync-token-0123456789abcdef0123456789';

test.describe.serial('Fleet management (master → slave)', () => {
  let master: BrowserContext;
  let instanceId: number | null = null;

  test.beforeAll(async ({ browser }) => {
    master = await loginContext(browser, MASTER);
  });

  test.afterAll(async () => {
    if (master) {
      if (instanceId !== null) {
        await master.request.delete(`${MASTER}/api/v1/instances/${instanceId}`, { headers: { Origin: MASTER } });
      }
      await master.close();
    }
  });

  test('shows the Fleet page', async () => {
    const page = await master.newPage();
    await page.goto(`${MASTER}/fleet`);
    await expect(page.getByRole('heading', { name: 'Fleet', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Environments', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Nodes', exact: true })).toBeVisible();
    await expect(page.getByRole('button', { name: 'New environment' }).first()).toBeEnabled();
    await page.close();
  });

  test('creates an environment and deletes it', async () => {
    const response = await master.request.post(`${MASTER}/api/v1/fleet/environments`, {
      data: { name: 'e2e-production', promotionOnly: true },
      headers: { 'Content-Type': 'application/json', Origin: MASTER },
    });
    expect(response.status()).toBe(201);
    const environment = (await response.json()) as { id: number; name: string; promotionOnly: boolean };
    expect(environment).toMatchObject({ name: 'e2e-production', promotionOnly: true });

    const removed = await master.request.delete(`${MASTER}/api/v1/fleet/environments/${environment.id}`, { headers: { Origin: MASTER } });
    expect(removed.status()).toBe(204);
  });

  test('reports the slave in sync after a sync', async () => {
    const created = await master.request.post(`${MASTER}/api/v1/instances`, {
      data: { name: 'fleet-e2e-slave', baseUrl: 'http://web-slave:3000', apiToken: TOKEN },
      headers: { 'Content-Type': 'application/json', Origin: MASTER },
    });
    expect(created.status()).toBe(201);
    instanceId = (await created.json()).id;

    const sync = await master.request.post(`${MASTER}/api/v1/instances/sync`, { headers: { Origin: MASTER } });
    expect(sync.status()).toBe(200);
    expect((await sync.json()).failed).toBe(0);

    const drift = await master.request.post(`${MASTER}/api/v1/fleet/drift`, { headers: { Origin: MASTER } });
    expect(drift.status()).toBe(200);
    const instance = (await drift.json()).find((item: { id: number }) => item.id === instanceId);
    expect(instance.drift).toMatchObject({ status: 'in_sync', localChanges: false });
    expect(instance.drift.reportedVersion).toEqual(expect.any(String));
  });
});
