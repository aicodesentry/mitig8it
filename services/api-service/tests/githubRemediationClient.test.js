jest.mock('axios', () => ({ create: jest.fn() }));

const axios = require('axios');
const { GitHubRemediationClient } = require('../src/services/githubRemediationClient');

let instance;

beforeEach(() => {
  jest.clearAllMocks();
  instance = { post: jest.fn(async () => ({ data: { ok: true } })) };
  axios.create.mockReturnValue(instance);
  process.env.GITHUB_SERVICE_INTERNAL_SECRET = 'internal-secret';
  delete process.env.INTERNAL_SERVICE_TRANSPORT;
});

afterEach(() => {
  delete process.env.GITHUB_SERVICE_URL;
  delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
});

test('the REST path carries the internal secret header and nothing else for auth', async () => {
  process.env.GITHUB_SERVICE_URL = 'http://github:8081/';
  const client = new GitHubRemediationClient();
  await client.snapshot({ pull_number: 1 });
  const config = axios.create.mock.calls[0][0];
  expect(config.baseURL).toBe('http://github:8081');
  expect(config.headers['x-internal-secret']).toBe('internal-secret');
  expect(config.headers.Authorization).toBeUndefined();
  expect(instance.post).toHaveBeenCalledWith('/internal/github/remediation/snapshot', { pull_number: 1 });
});

test('the REST path refuses to start without a secret', () => {
  process.env.GITHUB_SERVICE_URL = 'http://github:8081';
  delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
  expect(() => new GitHubRemediationClient()).toThrow('GitHub remediation dependency is not configured');
});
