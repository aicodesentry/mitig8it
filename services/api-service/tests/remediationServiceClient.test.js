jest.mock('axios', () => ({ create: jest.fn() }));

const axios = require('axios');
const { RemediationServiceClient } = require('../src/services/remediationServiceClient');

let instance;

beforeEach(() => {
  jest.clearAllMocks();
  instance = { post: jest.fn(async () => ({ data: { state: 'queued' } })), get: jest.fn(async () => ({ data: { state: 'ready' } })) };
  axios.create.mockReturnValue(instance);
  process.env.REMEDIATION_SERVICE_URL = 'http://remediation:8080/';
  process.env.REMEDIATION_SERVICE_INTERNAL_SECRET = 'internal-secret';
});

afterEach(() => {
  delete process.env.REMEDIATION_SERVICE_URL;
  delete process.env.REMEDIATION_SERVICE_INTERNAL_SECRET;
});

test('the internal secret travels in both Authorization and x-internal-secret', async () => {
  const client = new RemediationServiceClient();
  const config = axios.create.mock.calls[0][0];
  expect(config.baseURL).toBe('http://remediation:8080');
  expect(config.headers.Authorization).toBe('Bearer internal-secret');
  expect(config.headers['x-internal-secret']).toBe('internal-secret');

  await client.repair({ job_id: 'job-1' }, { traceparent: 'tp' });
  expect(instance.post).toHaveBeenCalledWith('/v1/repair-stages', { job_id: 'job-1' }, { headers: { traceparent: 'tp' } });
});

test('the status read uses the same client and escapes the execution id', async () => {
  await new RemediationServiceClient().getExecution('exec 1');
  expect(instance.get).toHaveBeenCalledWith('/v1/repair/exec%201', { headers: {} });
});

test('a missing secret refuses to build an unauthenticated client', () => {
  delete process.env.REMEDIATION_SERVICE_INTERNAL_SECRET;
  expect(() => new RemediationServiceClient()).toThrow('Repair service dependency is not configured');
});
