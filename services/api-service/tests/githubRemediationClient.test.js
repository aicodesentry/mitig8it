jest.mock('../src/clients/githubGrpcClient', () => ({
  GitHubGrpcClient: jest.fn(function GitHubGrpcClient(target) {
    this.target = target;
    this.snapshotRemediation = jest.fn(async () => ({ ok: true }));
  }),
}));

const { GitHubGrpcClient } = require('../src/clients/githubGrpcClient');
const { GitHubRemediationClient } = require('../src/services/githubRemediationClient');

beforeEach(() => {
  jest.clearAllMocks();
  process.env.GITHUB_SERVICE_INTERNAL_SECRET = 'internal-secret';
});

afterEach(() => {
  delete process.env.GITHUB_GRPC_URL;
  delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
});

test('the client reaches the adapter through the gRPC client at GITHUB_GRPC_URL', async () => {
  process.env.GITHUB_GRPC_URL = 'github:8080';
  const client = new GitHubRemediationClient();
  await expect(client.snapshot({ pull_number: 1 })).resolves.toEqual({ ok: true });
  expect(GitHubGrpcClient).toHaveBeenCalledWith('github:8080');
  expect(GitHubGrpcClient.mock.instances[0].snapshotRemediation).toHaveBeenCalledWith({ pull_number: 1 });
});

test('the client refuses to start without a secret', () => {
  delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
  expect(() => new GitHubRemediationClient()).toThrow('GitHub remediation dependency is not configured');
  expect(GitHubGrpcClient).not.toHaveBeenCalled();
});
