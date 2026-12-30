import moment from 'moment';

import AuditController from './audit.controller';

test('audit controls use the server retention and refresh delivery counts with the existing request', async () => {
  const loki = { sent: 4, failed: 1, dropped: 0 };
  const get = jest.fn().mockResolvedValueOnce({ data: { logs: [], totalCount: 0, retentionDays: 30, loki } }).mockResolvedValueOnce({ data: { logs: [], totalCount: 0 } });
  const ctrl = new AuditController({ get }, { current: { name: 'portainer.authLogs' } }, { isAdmin: () => true });
  await ctrl.$onInit();
  expect(ctrl.earliest).toBe(moment().subtract(30, 'days').format('YYYY-MM-DD'));
  expect(ctrl.loki).toEqual(loki);
  expect(get).toHaveBeenCalledTimes(1);
  await ctrl.load();
  expect(ctrl.loki).toBeUndefined();
  expect(ctrl.retentionDays).toBe(7);
});
